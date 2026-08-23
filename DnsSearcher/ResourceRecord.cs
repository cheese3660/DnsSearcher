namespace DnsSearcher;


/// <summary>
/// A resource record with all the wire compressed data expanded
/// </summary>
/// <param name="Name">The name of the record</param>
/// <param name="Type">The type of the record</param>
/// <param name="TimeToLive">The time to live of the record in seconds</param>
/// <param name="Data">The record data - encoded as a string, depending on the RR type with a fallback</param>
public record ResourceRecord(string Name, ResourceRecordType Type, uint TimeToLive, string Data);