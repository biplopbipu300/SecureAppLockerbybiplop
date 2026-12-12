using System;
using System.Security.Cryptography;
using System.Text;

namespace SecureAppLocker.Core
{
    /// <summary>
    /// Master-password / recovery-code storage.
    ///
    /// New format (versioned, one-way):
    ///   pbkdf2-sha256$&lt;iterations&gt;$&lt;salt-base64&gt;$&lt;hash-base64&gt;
    /// PBKDF2-HMAC-SHA256, 600,000 iterations, 16-byte random salt,
    /// 32-byte derived key, constant-time comparison.
    ///
    /// Legacy format (pre-hardening installs): base64 DPAPI blob
    /// (LocalMachine) containing the plaintext secret. Verify() still
    /// accepts it so existing installs can log in once; callers should
    /// rehash with Hash() after a successful legacy verify
    /// (see IsLegacyFormat). Nothing new is ever written in legacy format.
    /// </summary>
    public static class PasswordHasher
    {
        private const string Prefix = "pbkdf2-sha256";
        private const int Iterations = 600_000;
        private const int SaltSizeBytes = 16;
        private const int HashSizeBytes = 32;

        // Bounds for values read back from config: reject absurd work
        // factors so a tampered config cannot turn verify into a DoS,
        // while still accepting future iteration increases.
        private const int MinIterations = 100_000;
        private const int MaxIterations = 5_000_000;

        public static string Hash(string password)
        {
            if (password == null) throw new ArgumentNullException(nameof(password));

            byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
                password, salt, Iterations, HashAlgorithmName.SHA256, HashSizeBytes);

            return $"{Prefix}${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
        }

        public static bool IsLegacyFormat(string? stored)
        {
            return !string.IsNullOrEmpty(stored) &&
                   !stored.StartsWith(Prefix + "$", StringComparison.Ordinal);
        }

        /// <summary>
        /// True for a stored value Verify() could ever accept:
        /// well-formed PBKDF2, or a legacy DPAPI blob that actually
        /// decrypts on this machine. Used to reject config updates
        /// carrying a garbage hash (protection on, nobody can unlock).
        /// Empty is well-formed (setup required).
        /// </summary>
        public static bool IsWellFormedStoredSecret(string? stored)
        {
            if (string.IsNullOrEmpty(stored))
                return true;
            try
            {
                if (stored.StartsWith(Prefix + "$", StringComparison.Ordinal))
                {
                    string[] parts = stored.Split('$');
                    if (parts.Length != 4 || parts[0] != Prefix)
                        return false;
                    if (!int.TryParse(parts[1], out int iterations) ||
                        iterations < MinIterations || iterations > MaxIterations)
                        return false;
                    byte[] salt = Convert.FromBase64String(parts[2]);
                    byte[] hash = Convert.FromBase64String(parts[3]);
                    return salt.Length is >= 8 and <= 64 &&
                           hash.Length is >= 16 and <= 64;
                }
                // Legacy: must at least decrypt as a DPAPI blob here.
                CryptoHelper.UnprotectLocalData(Convert.FromBase64String(stored));
                return true;
            }
            catch
            {
                return false;
            }
        }

        public static bool Verify(string? password, string? stored)
        {
            if (string.IsNullOrEmpty(password) || string.IsNullOrEmpty(stored))
                return false;

            try
            {
                if (stored.StartsWith(Prefix + "$", StringComparison.Ordinal))
                    return VerifyPbkdf2(password, stored);

                return VerifyLegacyDpapi(password, stored);
            }
            catch
            {
                // Malformed stored value: fail closed, never throw to callers.
                return false;
            }
        }

        private static bool VerifyPbkdf2(string password, string stored)
        {
            string[] parts = stored.Split('$');
            if (parts.Length != 4 || parts[0] != Prefix)
                return false;

            if (!int.TryParse(parts[1], out int iterations) ||
                iterations < MinIterations || iterations > MaxIterations)
                return false;

            byte[] salt = Convert.FromBase64String(parts[2]);
            byte[] expectedHash = Convert.FromBase64String(parts[3]);
            if (salt.Length < 8 || salt.Length > 64 ||
                expectedHash.Length < 16 || expectedHash.Length > 64)
                return false;

            byte[] actualHash = Rfc2898DeriveBytes.Pbkdf2(
                password, salt, iterations, HashAlgorithmName.SHA256, expectedHash.Length);

            return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
        }

        private static bool VerifyLegacyDpapi(string password, string stored)
        {
            byte[] encryptedBytes = Convert.FromBase64String(stored);
            string decrypted = CryptoHelper.UnprotectLocalData(encryptedBytes);

            byte[] actual = Encoding.UTF8.GetBytes(password);
            byte[] expected = Encoding.UTF8.GetBytes(decrypted);
            return actual.Length == expected.Length &&
                   CryptographicOperations.FixedTimeEquals(actual, expected);
        }
    }
}
