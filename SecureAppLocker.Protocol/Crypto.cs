using System.Security.Cryptography;
using System.Text;

namespace SecureAppLocker.Protocol;

/// <summary>
/// PBKDF2-HMAC-SHA256 password hashing for relay accounts.
/// Same versioned format as SecureAppLocker.Core.PasswordHasher
/// (pbkdf2-sha256$iterations$salt$hash) but without the legacy DPAPI
/// path, so it runs on Linux. Core cannot be referenced by the relay
/// (net10.0-windows), hence this shared copy in Protocol.
/// </summary>
public static class RelayPasswordHasher
{
    private const string Prefix = "pbkdf2-sha256";
    private const int Iterations = 600_000;
    private const int SaltSizeBytes = 16;
    private const int HashSizeBytes = 32;
    private const int MinIterations = 100_000;
    private const int MaxIterations = 5_000_000;

    public static string Hash(string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password, salt, Iterations, HashAlgorithmName.SHA256, HashSizeBytes);
        return $"{Prefix}${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool Verify(string? password, string? stored)
    {
        if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(stored))
            return false;
        try
        {
            string[] parts = stored.Split('$');
            if (parts.Length != 4 || parts[0] != Prefix)
                return false;
            if (!int.TryParse(parts[1], out int iterations) ||
                iterations < MinIterations || iterations > MaxIterations)
                return false;
            byte[] salt = Convert.FromBase64String(parts[2]);
            byte[] expected = Convert.FromBase64String(parts[3]);
            if (salt.Length < 8 || salt.Length > 64 ||
                expected.Length < 16 || expected.Length > 64)
                return false;
            byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
                password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch
        {
            return false; // malformed stored value: fail closed
        }
    }
}

/// <summary>Random tokens (sessions, device credentials, pairing codes)
/// and their at-rest hashes. Raw tokens are shown once; only SHA-256
/// hashes are stored by the relay.</summary>
public static class Tokens
{
    public static string NewToken(int bytes = 32) =>
        Base64Url(RandomNumberGenerator.GetBytes(bytes));

    public static string Hash(string token) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    public static bool MatchesHash(string token, string expectedHexHash)
    {
        byte[] actual = Encoding.ASCII.GetBytes(Hash(token));
        byte[] expected = Encoding.ASCII.GetBytes(expectedHexHash ?? string.Empty);
        return actual.Length == expected.Length &&
               CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    // Unambiguous alphabet (no 0/O, 1/I/L) for codes a human types.
    private const string CodeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

    /// <summary>Human-typed one-time pairing code, e.g. "K7QX-9MDP".</summary>
    public static string NewPairingCode()
    {
        Span<char> chars = stackalloc char[9];
        for (int i = 0; i < 8; i++)
            chars[i < 4 ? i : i + 1] =
                CodeAlphabet[RandomNumberGenerator.GetInt32(CodeAlphabet.Length)];
        chars[4] = '-';
        return new string(chars);
    }

    public static string NormalizePairingCode(string? code) =>
        (code ?? string.Empty).Trim().ToUpperInvariant().Replace("-", string.Empty);

    private static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}

/// <summary>
/// ECDSA P-256 signing of command envelopes. The relay owns the
/// signing key (persisted in its data directory / env); each agent
/// pins the relay public key it received at pairing and verifies
/// every envelope before acting. A leaked relay database alone
/// therefore cannot forge commands, and even a forged unlock still
/// needs the device master password, verified only on the PC.
/// </summary>
public static class CommandSigning
{
    public static ECDsa CreateKey() => ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public static string ExportPublicKeyPem(ECDsa key) =>
        key.ExportSubjectPublicKeyInfoPem();

    public static string ExportPrivateKeyPem(ECDsa key) =>
        key.ExportECPrivateKeyPem();

    public static ECDsa ImportPrivateKeyPem(string pem)
    {
        var key = ECDsa.Create();
        key.ImportFromPem(pem);
        return key;
    }

    /// <summary>Canonical string that is signed. Includes a hash of the
    /// password (never the password itself) so the payload cannot be
    /// swapped in transit without invalidating the signature.</summary>
    public static string Canonical(CommandEnvelope e)
    {
        string passwordHash = string.IsNullOrEmpty(e.Password)
            ? string.Empty
            : Tokens.Hash(e.Password);
        return string.Join('|',
            "v1", e.Id, e.DeviceId, e.Type, e.Minutes.ToString(),
            e.IssuedAtUnix.ToString(), e.ExpiresAtUnix.ToString(),
            e.Nonce, passwordHash);
    }

    public static void Sign(ECDsa key, CommandEnvelope envelope)
    {
        byte[] data = Encoding.UTF8.GetBytes(Canonical(envelope));
        byte[] signature = key.SignData(data, HashAlgorithmName.SHA256);
        envelope.Signature = Convert.ToBase64String(signature);
    }

    public static bool Verify(string relayPublicKeyPem, CommandEnvelope envelope)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(relayPublicKeyPem);
            byte[] data = Encoding.UTF8.GetBytes(Canonical(envelope));
            byte[] signature = Convert.FromBase64String(envelope.Signature);
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false; // malformed key/signature: fail closed
        }
    }
}
