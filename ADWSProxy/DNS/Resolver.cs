using System.Net;

namespace ADWSProxy.DNS
{
    // Spoofing resolver: answers every A lookup with the proxy's own IP and every relevant SRV lookup with
    // the proxy's IP and the matching port, so AD clients are steered at the proxy.
    internal class Resolver
    {
        private static readonly log4net.ILog logger = LogHelper.GetLogger(typeof(Resolver));

        public Resolver(ushort ldapPort, ushort gcPort, IPAddress? localIP = null)
        {
            LdapPort = ldapPort;
            GcPort = gcPort;
            Hostname = Dns.GetHostName();
            LocalIP = localIP ?? GetLocalIPAddress();
            // The SRV target is the proxy IP written as a DNS name; the client then A-resolves it, which this
            // resolver again answers with the proxy IP.
            LocalIPLabels = LocalIP.ToString().Split('.');
            logger.Info($"Resolver initialized. Host: {Hostname}, IP: {LocalIP}");
        }

        private ushort LdapPort { get; }
        private ushort GcPort { get; }
        private string Hostname { get; }
        private IPAddress LocalIP { get; }
        private string[] LocalIPLabels { get; }

        public List<DnsResourceRecord> Resolve(IReadOnlyList<DnsQuestion> questions)
        {
            var answers = new List<DnsResourceRecord>();
            foreach (var question in questions)
            {
                string name = question.Name;
                logger.Debug($"Processing type {question.Type} query for: {name}");

                switch (question.Type)
                {
                    case (ushort)DnsRecordType.A:
                        // Redirect all A-record lookups to the proxy's IP.
                        answers.Add(new DnsResourceRecord(question.Labels, (ushort)DnsRecordType.A,
                            DnsCodec.InternetClass, 3600, DnsCodec.ARecordData(LocalIP)));
                        logger.Debug($"Spoofed A: {name} -> {LocalIP}");
                        break;

                    case (ushort)DnsRecordType.Srv:
                        ushort targetPort = DetermineSrvPort(name);
                        answers.Add(new DnsResourceRecord(question.Labels, (ushort)DnsRecordType.Srv,
                            DnsCodec.InternetClass, 3600,
                            DnsCodec.SrvRecordData(0, 100, targetPort, LocalIPLabels)));
                        logger.Info($"Spoofed SRV: {name} -> {LocalIP}:{targetPort}");
                        break;

                    default:
                        // Other record types get no answer (empty NoError response).
                        logger.Debug($"Ignoring unsupported record type: {question.Type}");
                        break;
                }
            }
            return answers;
        }

        private ushort DetermineSrvPort(string queryName)
        {
            if (queryName.Contains("_ldap._tcp")) return LdapPort;
            if (queryName.Contains("_gc._tcp")) return GcPort;
            if (queryName.Contains("_identity._tcp") || queryName.Contains("_adws._tcp"))
            {
                return 9389;
            }

            return 1;
        }

        private static IPAddress GetLocalIPAddress()
        {
            return Dns.GetHostEntry(Dns.GetHostName()).AddressList
                .FirstOrDefault(ip => ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
                ?? throw new Exception("No IPv4 address found!");
        }
    }
}
