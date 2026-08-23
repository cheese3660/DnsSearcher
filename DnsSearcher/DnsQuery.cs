using System.Buffers.Binary;
using System.Text;

namespace DnsSearcher;

public class DnsQuery(Question question)
{
    public readonly ushort TransactionId = (ushort)Random.Shared.NextInt64(65535);
    public readonly Question Question = question;

    public byte[] Encode()
    {
        // Span<byte> buffer = stackalloc byte[65535];
        var buffer = new byte[65535];
        var ptr = 0;
        BinaryPrimitives.WriteUInt16BigEndian(buffer, TransactionId);
        ptr += 2;
        // QR=0 Opcode=0000 AA=0 TC=0 RD=1 | RA=0 Z=000 RCODE=0000  (standard recursive query)
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan()[ptr..], 0b0_0000_0_0_1_0_000_0000);
        ptr += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan()[ptr..], 1);
        ptr += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan()[ptr..], 0);
        ptr += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan()[ptr..], 0);
        ptr += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan()[ptr..], 0);
        ptr += 2;
        ptr += EncodeName(buffer, ptr, Question.Name);
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan()[ptr..], (ushort)Question.Type);
        ptr += 2;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan()[ptr..], 1);
        ptr += 2;
        Array.Resize(ref buffer, ptr);
        return buffer;
    }

    private static int EncodeName(Span<byte> buffer, int offset, string name)
    {
        var parts = name.Split('.');
        var originalOffset = offset;
        foreach (var part in parts)
        {
            offset += EncodeLabel(buffer, offset, part);
        }
        buffer[offset] = 0;
        return (offset - originalOffset) + 1;
    }

    private static int EncodeLabel(Span<byte> buffer, int offset, string label)
    {
        // We don't compress these here - That should only be done by the DNS server
        var labelBytes = Encoding.ASCII.GetBytes(label);
        buffer[offset] = (byte)labelBytes.Length;
        labelBytes.AsSpan().CopyTo(buffer[(offset+1)..]);
        return labelBytes.Length + 1;
    }
}