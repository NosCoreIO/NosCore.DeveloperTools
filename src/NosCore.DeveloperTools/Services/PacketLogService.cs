using NosCore.DeveloperTools.Models;

namespace NosCore.DeveloperTools.Services;

/// <summary>
/// Passes captured packets on to the UI, which keeps the ones it shows.
/// </summary>
public sealed class PacketLogService
{
    public event EventHandler<LoggedPacket>? PacketLogged;

    public event EventHandler? Cleared;

    public void Clear() => Cleared?.Invoke(this, EventArgs.Empty);

    public void Add(LoggedPacket packet) => PacketLogged?.Invoke(this, packet);
}
