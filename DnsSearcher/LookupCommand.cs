using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using Spectre.Console;
using Spectre.Console.Cli;

namespace DnsSearcher;

public class LookupSettings : CommandSettings
{
    [CommandArgument(0, "<domains>")]
    [Description("The list of domains to lookup")]
    public string[] Domains { get; set; } = [];

    [CommandOption("-s|--server <server>")]
    [Description("The DNS server to lookup")]
    public string DnsServer { get; set; } = "8.8.8.8";

    [CommandOption("-t|--type <type>")]
    [Description("A resource record type to lookup")]
    public ResourceRecordType[] RecordTypes { get; set; } = [];
}

public class LookupCommand : AsyncCommand<LookupSettings>
{
    protected async override Task<int> ExecuteAsync(CommandContext context, LookupSettings settings,
        CancellationToken cancellationToken)
    {
        // Let's set up the queries
        List<DnsQuery> queries = [];
        List<byte[]> encodedQueries = [];
        if (settings.RecordTypes.Length == 0)
        {
            settings.RecordTypes = [ResourceRecordType.ANY];
        }


        AnsiConsole.MarkupLine("[bold]--- Questions ---[/]");
        AnsiConsole.MarkupLine($"[aqua]DNS server[/] - {settings.DnsServer}");
        queries.AddRange(from domain in settings.Domains
            from type in settings.RecordTypes
            select new DnsQuery(new Question(domain, type)));
        encodedQueries.EnsureCapacity(queries.Count);
        var table = new Table().AddColumn("[bold]Domain[/]").AddColumn("[bold]Type[/]")
            .AddColumn("[bold]Transaction ID[/]").AddColumn("[bold]Query Size[/]").AddColumn("[bold]Start with TCP[/]");
        foreach (var query in queries)
        {
            var encoded = query.Encode();
            var tcp = encoded.Length > 512;
            table.AddRow($"[blue]{query.Question.Name}[/]", $"[gold1]{query.Question.Type}[/]",
                $"[magenta]{query.TransactionId}[/]", $"[magenta]{encoded.Length}[/]",
                tcp ? "[green]yes[/]" : "[red]no[/]");
            encodedQueries.Add(encoded);
        }

        AnsiConsole.Write(table);
        List<DnsResponse> collatedResponses = [];
        collatedResponses.EnsureCapacity(queries.Count);
        var ip = IPAddress.Parse(settings.DnsServer);
        var endpoint = new IPEndPoint(ip, 53);
        using var timeoutCts = new CancellationTokenSource();
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(timeoutCts.Token, cancellationToken);
        foreach (var (query, encodedQuery) in queries.Zip(encodedQueries))
        {
            AnsiConsole.MarkupLine($"[bold]--- Transaction [magenta]{query.TransactionId}[/] ---[/]");
            if (encodedQuery.Length > 512)
            {
                try
                {
                    using var client = new TcpClient(settings.DnsServer, 53);
                    await using var stream = client.GetStream();
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                    try
                    {
                        AnsiConsole.Markup("Sending over TCP ... ");
                        await stream.WriteAsync(encodedQuery, linkedCts.Token);
                    }
                    catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
                    {
                        AnsiConsole.MarkupLine("[red]timeout[/]");
                        if (!timeoutCts.TryReset())
                        {
                            AnsiConsole.MarkupLine("[bold red]CRITICAL[/]: Unable to reset CTS, quitting");
                            return 1;
                        }

                        continue;
                    }
                    catch (OperationCanceledException)
                    {
                        AnsiConsole.MarkupLine("[bold red]cancelled![/]");
                        return 1;
                    }

                    AnsiConsole.MarkupLine("[green]sent[/]");
                    timeoutCts.CancelAfter(Timeout.Infinite);
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                    byte[] response;
                    try
                    {
                        AnsiConsole.MarkupLine("Receiving over TCP ... ");
                        var lengthBytes = "\0\0"u8.ToArray();
                        await stream.ReadExactlyAsync(lengthBytes, linkedCts.Token);
                        var length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
                        response = new byte[length];
                        await stream.ReadExactlyAsync(response, linkedCts.Token);
                    }
                    catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
                    {
                        AnsiConsole.MarkupLine("[red]timeout[/]");
                        if (!timeoutCts.TryReset())
                        {
                            AnsiConsole.MarkupLine("[bold red]CRITICAL[/]: Unable to reset CTS, quitting");
                            return 1;
                        }

                        continue;
                    }
                    catch (OperationCanceledException)
                    {
                        AnsiConsole.MarkupLine("[bold red]cancelled![/]");
                        return 1;
                    }

                    AnsiConsole.MarkupLine("[green]received[/]");
                    timeoutCts.CancelAfter(Timeout.Infinite);

                    var parsed = new DnsResponse(response);
                    collatedResponses.Add(parsed);
                }
                catch (Exception e)
                {
                    AnsiConsole.WriteException(e);
                }
            }
            else
            {
                try
                {
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                    using var client = new UdpClient();
                    try
                    {
                        AnsiConsole.Markup("Sending over UDP ... ");
                        await client.SendAsync(encodedQuery, settings.DnsServer, 53, linkedCts.Token);
                    }
                    catch (TimeoutException)
                    {
                        AnsiConsole.MarkupLine("[red]timeout[/]");
                        if (!timeoutCts.TryReset())
                        {
                            AnsiConsole.MarkupLine("[red]CRITICAL[/]: Unable to reset CTS, quitting");
                            return 1;
                        }

                        continue;
                    }
                    catch (OperationCanceledException)
                    {
                        AnsiConsole.MarkupLine("[bold red]cancelled![/]");
                        return 1;
                    }

                    AnsiConsole.MarkupLine("[green]sent[/]");
                    timeoutCts.CancelAfter(Timeout.Infinite);
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                    byte[] response;
                    try
                    {
                        AnsiConsole.Markup("Receiving over UDP ... ");
                        var udp = await client.ReceiveAsync(linkedCts.Token);
                        response = udp.Buffer;
                    }
                    catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
                    {
                        AnsiConsole.MarkupLine("[red]timeout[/]");
                        if (!timeoutCts.TryReset())
                        {
                            AnsiConsole.MarkupLine("[bold red]CRITICAL[/]: Unable to reset CTS, quitting");
                            return 1;
                        }

                        continue;
                    }
                    catch (OperationCanceledException)
                    {
                        AnsiConsole.MarkupLine("[bold red]cancelled![/]");
                        return 1;
                    }

                    AnsiConsole.MarkupLine("[green]received[/]");
                    timeoutCts.CancelAfter(Timeout.Infinite);

                    var parsed = new DnsResponse(response);
                    collatedResponses.Add(parsed);
                }
                catch (RerequestException)
                {
                    try
                    {
                        using var client = new TcpClient(settings.DnsServer, 53);
                        await using var stream = client.GetStream();
                        timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                        try
                        {
                            AnsiConsole.Markup("Resending over TCP ... ");
                            await stream.WriteAsync(encodedQuery, linkedCts.Token);
                        }
                        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
                        {
                            AnsiConsole.MarkupLine("[red]timeout[/]");
                            if (!timeoutCts.TryReset())
                            {
                                AnsiConsole.MarkupLine("[bold red]CRITICAL[/]: Unable to reset CTS, quitting");
                                return 1;
                            }

                            continue;
                        }
                        catch (OperationCanceledException)
                        {
                            AnsiConsole.MarkupLine("[bold red]cancelled![/]");
                            return 1;
                        }

                        AnsiConsole.MarkupLine("[green]sent[/]");
                        timeoutCts.CancelAfter(Timeout.Infinite);
                        timeoutCts.CancelAfter(TimeSpan.FromSeconds(5));
                        byte[] response;
                        try
                        {
                            AnsiConsole.MarkupLine("Receiving over TCP ... ");
                            var lengthBytes = "\0\0"u8.ToArray();
                            await stream.ReadExactlyAsync(lengthBytes, linkedCts.Token);
                            var length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
                            response = new byte[length];
                            await stream.ReadExactlyAsync(response, linkedCts.Token);
                        }
                        catch (OperationCanceledException) when (timeoutCts.IsCancellationRequested)
                        {
                            AnsiConsole.MarkupLine("[red]timeout[/]");
                            if (!timeoutCts.TryReset())
                            {
                                AnsiConsole.MarkupLine("[bold red]CRITICAL[/]: Unable to reset CTS, quitting");
                                return 1;
                            }

                            continue;
                        }
                        catch (OperationCanceledException)
                        {
                            AnsiConsole.MarkupLine("[bold red]cancelled![/]");
                            return 1;
                        }

                        AnsiConsole.MarkupLine("[green]received[/]");
                        timeoutCts.CancelAfter(Timeout.Infinite);

                        var parsed = new DnsResponse(response);
                        collatedResponses.Add(parsed);
                    }
                    catch (Exception e)
                    {
                        AnsiConsole.WriteException(e);
                    }
                }
                catch (Exception e)
                {
                    AnsiConsole.WriteException(e);
                }
            }
        }

        AnsiConsole.MarkupLine("[bold]--- Response Table ---[/]");
        if (!collatedResponses.Any(x => x.Answers.Count > 0))
        {
            AnsiConsole.MarkupLine("[red]No requests succeeded or returned answers...[/]");
            return 1;
        }

        var table2 = new Table().AddColumn("[bold]Transaction ID[/]").AddColumn("[bold]Name[/]")
            .AddColumn("[bold]Type[/]").AddColumn("[bold]Response[/]");
        foreach (var collatedResponse in collatedResponses.Where(x => x.Answers.Count > 0))
        {
            var id = collatedResponse.TransactionId;
            foreach (var response in collatedResponse.Answers)
            {
                table2.AddRow($"[magenta]{id}[/]", $"[blue]{response.Name}[/]", $"[gold1]{response.Type}[/]",
                    response.Data);
            }
        }

        AnsiConsole.Write(table2);

        // var encoded = query.Encode();
        // var tcp = encoded.Length > 512;
        //
        // AnsiConsole.MarkupLine("[bold]--- Encoding ---[/]");
        // AnsiConsole.MarkupLine($"[green]Size[/] - {encoded.Length}");
        // AnsiConsole.MarkupLine($"[green]TCP[/] - {(tcp ? "[blue]Yes[/]" : "[red]No[/]")}");
        //
        // AnsiConsole.MarkupLine("[bold]--- Transfer ---[/]");
        //
        // DnsResponse response;
        // if (tcp)
        // {
        //     
        // }
        // else
        // {
        //     AnsiConsole.Markup("Sending over UDP ... ");
        //     var udpClient = new UdpClient();
        //     udpClient.Send(encoded, encoded.Length, settings.DnsServer, 53);
        //     AnsiConsole.MarkupLine("[green]Sent[/]");
        //     AnsiConsole.Markup("Receiving ... ");
        //     var remoteEndpoint = new IPEndPoint(IPAddress.Any, 0); 
        //     var responseBytes = udpClient.Receive(ref remoteEndpoint);
        //     AnsiConsole.MarkupLine($"[green]Response Size[/] - {responseBytes.Length}");
        //     try
        //     {
        //
        //     }
        //     catch (RerequestException)
        //     {
        //
        //     }
        //     catch (Exception e)
        //     {
        //         AnsiConsole.MarkupLine($"[red bold]Error[/] - {e.Message}");
        //     }
        // }

        return 0;
    }
}