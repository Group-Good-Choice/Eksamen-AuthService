using VaultSharp;
using VaultSharp.V1.AuthMethods;
using VaultSharp.V1.AuthMethods.Token;

namespace AuthService;

/// <summary>Reads JWT secrets from HashiCorp Vault with a fallback to environment variables.</summary>
public class JwtSecrets
{
    public string Secret { get; init; } = string.Empty;
    public string Issuer { get; init; } = string.Empty;
}

public static class VaultSecretReader
{
    private const string VaultPath = "passwords";
    private const string VaultMount = "secret";

    public static async Task<JwtSecrets> ReadAsync(NLog.Logger logger)
    {
        var vaultAddr = Environment.GetEnvironmentVariable("VAULT_ADDR") ?? "http://vault:8200";
        var vaultToken = Environment.GetEnvironmentVariable("VAULT_TOKEN")
                         ?? "00000000-0000-0000-0000-000000000000";

        try
        {
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, _, _, _) => true
            };

            IAuthMethodInfo authMethod = new TokenAuthMethodInfo(vaultToken);
            var settings = new VaultClientSettings(vaultAddr, authMethod)
            {
                MyHttpClientProviderFunc = _ => new HttpClient(handler)
                    { BaseAddress = new Uri(vaultAddr) }
            };

            IVaultClient client = new VaultClient(settings);
            var kv = await client.V1.Secrets.KeyValue.V2
                .ReadSecretAsync(path: VaultPath, mountPoint: VaultMount);

            var secret = kv.Data.Data["JwtSecret"]?.ToString()
                         ?? throw new Exception("JwtSecret not found in Vault");
            var issuer = kv.Data.Data["JwtIssuer"]?.ToString() ?? "gc-auth";

            logger.Info("JWT secrets loaded from Vault at {Addr}", vaultAddr);
            return new JwtSecrets { Secret = secret, Issuer = issuer };
        }
        catch (Exception ex)
        {
            logger.Warn(ex, "Vault unavailable — falling back to environment variables");

            return new JwtSecrets
            {
                Secret = Environment.GetEnvironmentVariable("Secret") ?? "dev-fallback-secret-change-me",
                Issuer = Environment.GetEnvironmentVariable("Issuer") ?? "gc-auth"
            };
        }
    }
}
