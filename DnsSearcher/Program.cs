using DnsSearcher;
using Spectre.Console.Cli;

var app = new CommandApp<LookupCommand>();
return app.Run(args);