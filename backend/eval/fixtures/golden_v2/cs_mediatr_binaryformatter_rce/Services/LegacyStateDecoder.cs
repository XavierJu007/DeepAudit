using System.IO;
using System.Runtime.Serialization.Formatters.Binary;

namespace LegacyImport.Services;

public interface ILegacyStateDecoder
{
    object DecodePayload(byte[] rawBytes);
}

public class LegacyStateDecoder : ILegacyStateDecoder
{
    public object DecodePayload(byte[] rawBytes)
    {
        using var stream = new MemoryStream(rawBytes);
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(stream);
    }
}
