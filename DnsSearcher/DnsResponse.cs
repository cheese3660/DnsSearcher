using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace DnsSearcher;

public class DnsResponse
{
    public readonly ushort TransactionId;
    public readonly List<Question> Questions;
    public readonly List<ResourceRecord> Answers;
    public readonly List<ResourceRecord> Authorities;
    public readonly List<ResourceRecord> Additional;
    
    public DnsResponse(byte[] responseData)
    {
        var span = responseData.AsSpan();
        TransactionId = BinaryPrimitives.ReadUInt16BigEndian(span);
        span = span[2..];
        var flags = BinaryPrimitives.ReadUInt16BigEndian(span);
        span = span[2..];
        var error = flags & 0x0F;
        if (error > 0)
        {
            throw new Exception($"DNS Server Returned Error - {error}");
        }
        var rerequest = ((flags >> 9) & 1) != 0;
        if (rerequest)
        {
            throw new RerequestException();
        }
        var numQuestions =  BinaryPrimitives.ReadUInt16BigEndian(span);
        span = span[2..];
        Questions = new List<Question>(numQuestions);
        var numAnswers = BinaryPrimitives.ReadUInt16BigEndian(span);
        span = span[2..];
        Answers = new List<ResourceRecord>(numAnswers);
        var numAuthorities = BinaryPrimitives.ReadUInt16BigEndian(span);
        span = span[2..];
        Authorities = new List<ResourceRecord>(numAuthorities);
        var numAdditional = BinaryPrimitives.ReadUInt16BigEndian(span);
        span = span[2..];
        Additional = new List<ResourceRecord>(numAdditional);

        for (int i = 0; i < numQuestions; i++)
        {
            ReadQuestion(ref span, responseData);
        }

        for (int i = 0; i < numAnswers; i++)
        {
            Answers.Add(ReadRecord(ref span, responseData));
        }

        for (int i = 0; i < numAuthorities; i++)
        {
            Authorities.Add(ReadRecord(ref span, responseData));
        }

        for (int i = 0; i < numAdditional; i++)
        {
            Additional.Add(ReadRecord(ref span, responseData));
        }
    }

    private ResourceRecord ReadRecord(ref Span<byte> span, byte[] responseData)
    {
        var name = ReadEncoded(ref span, responseData);
        var type = (ResourceRecordType)BinaryPrimitives.ReadUInt16BigEndian(span);
        // Skip the class here
        span = span[4..];
        var ttl = BinaryPrimitives.ReadUInt32BigEndian(span);
        span = span[4..];
        var dataLength = BinaryPrimitives.ReadUInt16BigEndian(span);
        span = span[2..];
        var data = span[..dataLength];
        span = span[dataLength..];
        var responseString = $"<unsupported [magenta]{dataLength}[/] bytes>";
        switch (type)
        {
            case ResourceRecordType.A:
            case ResourceRecordType.AAAA:
                var ip = new IPAddress(data);
                responseString = ip.ToString();
                break;
            case ResourceRecordType.CNAME:
            case ResourceRecordType.DNAME:
                responseString = string.Join('.', ReadEncoded(ref data, responseData));
                break;
            case ResourceRecordType.TXT:
                responseString = Encoding.ASCII.GetString(data);
                break;
            case ResourceRecordType.HINFO:
                var cpu = ReadCharacterString(ref data);
                var os = ReadCharacterString(ref data);
                responseString = $"[bold]CPU[/] - {cpu}, [bold]OS[/] - {os}";
                break;
        }
        return new ResourceRecord(string.Join('.',name), type, ttl, responseString);
    }

    private void ReadQuestion(ref Span<byte> span, byte[] responseData)
    {
        var name = ReadEncoded(ref span, responseData);
        var type = (ResourceRecordType)BinaryPrimitives.ReadUInt16BigEndian(span);
        // Skip the class here
        span = span[4..];
        Questions.Add(new Question(string.Join('.',name), type));
    }

    private static string[] ReadEncoded(ref Span<byte> span, byte[] responseData)
    {
        List<string> result = [];
        while (span[0] != 0x00)
        {
            var length = span[0];
            span = span[1..];
            if (length < 0xC0)
            {
                result.Add(Encoding.ASCII.GetString(span[..length]));
                span = span[length..];
            }
            else
            {
                var offset = length - 0xC0;
                offset <<= 8;
                offset |= span[0];
                span = span[1..];
                var fakeSpan = responseData.AsSpan()[offset..];
                var rest = ReadEncoded(ref fakeSpan, responseData);
                result.AddRange(rest);
                return result.ToArray();
            }
        }
        span = span[1..];
        return result.ToArray();
    }

    private static string ReadCharacterString(ref Span<byte> span)
    {
        var length = span[0];
        span = span[1..];
        var result = Encoding.ASCII.GetString(span[..length]);
        span = span[length..];
        return result;
    }
}