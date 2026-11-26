using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ADWSProxy.DNS
{
    // Minimal DNS record types this proxy answers. Values are the IANA TYPE codes.
    internal enum DnsRecordType : ushort
    {
        A = 1,
        Srv = 33
    }

    // A parsed question. Labels keep their on-the-wire case for echoing back; Name is lower-cased for logic.
    internal sealed class DnsQuestion(IReadOnlyList<string> labels, ushort type, ushort @class)
    {
        public IReadOnlyList<string> Labels { get; } = labels;
        public ushort Type { get; } = type;
        public ushort Class { get; } = @class;
        public string Name { get; } = string.Join('.', labels).ToLowerInvariant();
    }

    // A resource record to serialise into the answer section.
    internal sealed class DnsResourceRecord(IReadOnlyList<string> labels, ushort type, ushort @class, uint ttl, byte[] rData)
    {
        public IReadOnlyList<string> Labels { get; } = labels;
        public ushort Type { get; } = type;
        public ushort Class { get; } = @class;
        public uint Ttl { get; } = ttl;
        public byte[] RData { get; } = rData;
    }

    internal sealed class DnsQuery(ushort id, ushort flags, IReadOnlyList<DnsQuestion> questions)
    {
        public ushort Id { get; } = id;
        public ushort Flags { get; } = flags;
        public IReadOnlyList<DnsQuestion> Questions { get; } = questions;
    }

    // Hand-rolled DNS wire format: enough to parse a standard query and build a response with A / SRV answers.
    // Replaces ARSoft.Tools.Net, whose package pulled in a Microsoft.AspNetCore.App framework reference.
    internal static class DnsCodec
    {
        private const ushort ClassIn = 1;

        public static DnsQuery Parse(byte[] data)
        {
            if (data.Length < 12)
            {
                throw new FormatException("DNS message shorter than header");
            }
            ushort id = ReadUInt16(data, 0);
            ushort flags = ReadUInt16(data, 2);
            ushort questionCount = ReadUInt16(data, 4);

            int offset = 12;
            var questions = new List<DnsQuestion>(questionCount);
            for (int i = 0; i < questionCount; i++)
            {
                (List<string> labels, offset) = ReadName(data, offset);
                if (offset + 4 > data.Length)
                {
                    throw new FormatException("DNS question truncated");
                }
                ushort qType = ReadUInt16(data, offset);
                ushort qClass = ReadUInt16(data, offset + 2);
                offset += 4;
                questions.Add(new DnsQuestion(labels, qType, qClass));
            }
            return new DnsQuery(id, flags, questions);
        }

        public static byte[] BuildResponse(DnsQuery query, IReadOnlyList<DnsResourceRecord> answers)
        {
            var buffer = new List<byte>(256);

            int opcode = (query.Flags >> 11) & 0xF;
            int recursionDesired = (query.Flags >> 8) & 0x1;
            // QR=1 (response), AA=1 (authoritative), RCODE=0 (NoError); echo opcode and the RD bit.
            ushort responseFlags = (ushort)(0x8000 | (opcode << 11) | 0x0400 | (recursionDesired << 8));

            WriteUInt16(buffer, query.Id);
            WriteUInt16(buffer, responseFlags);
            WriteUInt16(buffer, (ushort)query.Questions.Count);
            WriteUInt16(buffer, (ushort)answers.Count);
            WriteUInt16(buffer, 0); // authority count
            WriteUInt16(buffer, 0); // additional count

            foreach (var question in query.Questions)
            {
                WriteName(buffer, question.Labels);
                WriteUInt16(buffer, question.Type);
                WriteUInt16(buffer, question.Class);
            }
            foreach (var answer in answers)
            {
                WriteName(buffer, answer.Labels);
                WriteUInt16(buffer, answer.Type);
                WriteUInt16(buffer, answer.Class);
                WriteUInt32(buffer, answer.Ttl);
                WriteUInt16(buffer, (ushort)answer.RData.Length);
                buffer.AddRange(answer.RData);
            }
            return [.. buffer];
        }

        // RDATA for an A record: the 4-byte IPv4 address.
        public static byte[] ARecordData(IPAddress address) => address.GetAddressBytes();

        // RDATA for an SRV record: priority, weight, port, then the target as a DNS name.
        public static byte[] SrvRecordData(ushort priority, ushort weight, ushort port, IReadOnlyList<string> targetLabels)
        {
            var buffer = new List<byte>();
            WriteUInt16(buffer, priority);
            WriteUInt16(buffer, weight);
            WriteUInt16(buffer, port);
            WriteName(buffer, targetLabels);
            return [.. buffer];
        }

        private static (List<string> labels, int next) ReadName(byte[] data, int offset)
        {
            var labels = new List<string>();
            int pos = offset;
            int next = -1; // position after the name in the outer stream (set before the first pointer jump)
            int guard = 0;
            while (true)
            {
                if (pos >= data.Length)
                {
                    throw new FormatException("DNS name truncated");
                }
                int length = data[pos];
                if ((length & 0xC0) == 0xC0)
                {
                    if (pos + 1 >= data.Length)
                    {
                        throw new FormatException("DNS name compression pointer truncated");
                    }
                    if (next == -1)
                    {
                        next = pos + 2;
                    }
                    pos = ((length & 0x3F) << 8) | data[pos + 1];
                    if (++guard > 128)
                    {
                        throw new FormatException("DNS name compression loop");
                    }
                    continue;
                }
                if (length == 0)
                {
                    pos++;
                    if (next == -1)
                    {
                        next = pos;
                    }
                    break;
                }
                pos++;
                if (pos + length > data.Length)
                {
                    throw new FormatException("DNS label truncated");
                }
                labels.Add(Encoding.ASCII.GetString(data, pos, length));
                pos += length;
            }
            return (labels, next);
        }

        private static void WriteName(List<byte> buffer, IReadOnlyList<string> labels)
        {
            foreach (var label in labels)
            {
                byte[] bytes = Encoding.ASCII.GetBytes(label);
                if (bytes.Length is 0 or > 63)
                {
                    throw new FormatException("DNS label length out of range");
                }
                buffer.Add((byte)bytes.Length);
                buffer.AddRange(bytes);
            }
            buffer.Add(0); // root label terminator
        }

        private static ushort ReadUInt16(byte[] data, int offset) => (ushort)((data[offset] << 8) | data[offset + 1]);

        private static void WriteUInt16(List<byte> buffer, ushort value)
        {
            buffer.Add((byte)(value >> 8));
            buffer.Add((byte)(value & 0xFF));
        }

        private static void WriteUInt32(List<byte> buffer, uint value)
        {
            buffer.Add((byte)(value >> 24));
            buffer.Add((byte)(value >> 16));
            buffer.Add((byte)(value >> 8));
            buffer.Add((byte)(value & 0xFF));
        }

        public const ushort InternetClass = ClassIn;
    }

    // UDP + TCP DNS listener on port 53. Each received query is parsed, handed to the resolver for answer
    // records, and the serialised response is returned to the client.
    internal sealed class DnsServer : IDisposable
    {
        private static readonly log4net.ILog logger = LogHelper.GetLogger(typeof(DnsServer));

        private readonly Func<IReadOnlyList<DnsQuestion>, List<DnsResourceRecord>> _resolve;
        private readonly int _port;
        private readonly CancellationTokenSource _cts = new();
        private UdpClient? _udp;
        private TcpListener? _tcp;

        public DnsServer(Func<IReadOnlyList<DnsQuestion>, List<DnsResourceRecord>> resolve, int port = 53)
        {
            _resolve = resolve;
            _port = port;
        }

        public void Start()
        {
            _udp = new UdpClient(new IPEndPoint(IPAddress.Any, _port));
            _tcp = new TcpListener(IPAddress.Any, _port);
            _tcp.Start();
            _ = Task.Run(() => UdpLoopAsync(_cts.Token));
            _ = Task.Run(() => TcpLoopAsync(_cts.Token));
        }

        private async Task UdpLoopAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                UdpReceiveResult received;
                try
                {
                    received = await _udp!.ReceiveAsync(token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    logger.Debug($"UDP receive error: {ex.Message}");
                    continue;
                }
                try
                {
                    byte[] response = Handle(received.Buffer);
                    if (response.Length > 0)
                    {
                        await _udp!.SendAsync(response, received.RemoteEndPoint, token);
                    }
                }
                catch (Exception ex)
                {
                    logger.Debug($"UDP handling error: {ex.Message}");
                }
            }
        }

        private async Task TcpLoopAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                TcpClient client;
                try
                {
                    client = await _tcp!.AcceptTcpClientAsync(token);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (Exception ex)
                {
                    logger.Debug($"TCP accept error: {ex.Message}");
                    continue;
                }
                _ = Task.Run(() => HandleTcpAsync(client, token));
            }
        }

        private async Task HandleTcpAsync(TcpClient client, CancellationToken token)
        {
            using (client)
            {
                try
                {
                    using var stream = client.GetStream();
                    // DNS over TCP prefixes each message with a 2-byte big-endian length.
                    byte[] lengthPrefix = await ReadExactlyAsync(stream, 2, token);
                    int length = (lengthPrefix[0] << 8) | lengthPrefix[1];
                    byte[] message = await ReadExactlyAsync(stream, length, token);

                    byte[] response = Handle(message);
                    if (response.Length > 0)
                    {
                        byte[] framed = new byte[2 + response.Length];
                        framed[0] = (byte)(response.Length >> 8);
                        framed[1] = (byte)(response.Length & 0xFF);
                        Buffer.BlockCopy(response, 0, framed, 2, response.Length);
                        await stream.WriteAsync(framed, token);
                    }
                }
                catch (Exception ex)
                {
                    logger.Debug($"TCP handling error: {ex.Message}");
                }
            }
        }

        private byte[] Handle(byte[] data)
        {
            DnsQuery query;
            try
            {
                query = DnsCodec.Parse(data);
            }
            catch (Exception ex)
            {
                logger.Debug($"Failed to parse DNS query: {ex.Message}");
                return [];
            }
            List<DnsResourceRecord> answers = _resolve(query.Questions);
            return DnsCodec.BuildResponse(query, answers);
        }

        private static async Task<byte[]> ReadExactlyAsync(NetworkStream stream, int count, CancellationToken token)
        {
            byte[] buffer = new byte[count];
            int read = 0;
            while (read < count)
            {
                int n = await stream.ReadAsync(buffer.AsMemory(read, count - read), token);
                if (n == 0)
                {
                    throw new EndOfStreamException("DNS TCP stream closed before the full message was read");
                }
                read += n;
            }
            return buffer;
        }

        public void Dispose()
        {
            _cts.Cancel();
            _udp?.Dispose();
            _tcp?.Stop();
            _cts.Dispose();
        }
    }
}
