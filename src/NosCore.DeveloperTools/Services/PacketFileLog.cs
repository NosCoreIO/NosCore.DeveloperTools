using NosCore.DeveloperTools.Models;

namespace NosCore.DeveloperTools.Services;

/// <summary>
/// Mirrors every captured packet to an append-only text file so the log
/// survives a crash or restart. Each packet is flushed immediately — the
/// priority is never losing a line, not throughput.
/// </summary>
public sealed class PacketFileLog : IDisposable
{
    private readonly PacketLogService _log;
    private readonly string _path;
    private readonly object _lock = new();

    public PacketFileLog(PacketLogService log, string path)
    {
        _log = log;
        _path = path;

        try
        {
            var dir = System.IO.Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir))
            {
                System.IO.Directory.CreateDirectory(dir);
            }

            System.IO.File.AppendAllText(_path,
                $"=== session started {DateTime.Now:yyyy-MM-dd HH:mm:ss} ==={Environment.NewLine}");
        }
        catch (Exception ex)
        {
            DiagnosticLog.Error("PacketFileLog init", ex);
        }

        _log.PacketLogged += OnPacketLogged;
    }

    public string Path => _path;

    private void OnPacketLogged(object? sender, LoggedPacket packet)
    {
        try
        {
            lock (_lock)
            {
                System.IO.File.AppendAllText(_path, packet + Environment.NewLine);
            }
        }
        catch (Exception ex)
        {
            DiagnosticLog.Error("PacketFileLog write", ex);
        }
    }

    public void Dispose()
    {
        _log.PacketLogged -= OnPacketLogged;
    }
}
