using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using MailKit;
using MailKit.Net.Imap;
using MailKit.Security;
using MimeKit;

// One-shot MailKit transport; source ownership, native/existing mirror lock,
// durable outbox claim and signed operator scope belong to the Node coordinator.
// This binary never reads SQL or grants itself any release authority.
// No log contains credentials, raw MIME, IMAP replies, paths or token values.
internal sealed record DeliveryInput(
    string MailboxId, string Username, string Password,
    string TlsCertificateSha256, string RawMimeBase64, string Host, int Port,
    string? Operation = null);
internal static class Program
{
    static int Main()
    {
        try
        {
            var disposable = Environment.GetEnvironmentVariable("HLP251_NATIVE_SANDBOX_MODE") == "isolated" &&
                Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true";
            var grantedProduction = Environment.GetEnvironmentVariable("NODE_ENV") == "production" &&
                Environment.GetEnvironmentVariable("HLP274_NATIVE_DELIVERY_COORDINATOR_VERIFIED") == "1" &&
                Environment.GetEnvironmentVariable("HLP274_RELEASE_TICKET") == "HLP-274";
            if (!OperatingSystem.IsLinux() || !(disposable || grantedProduction))
                throw new InvalidOperationException("NATIVE_TRANSPORT_DISABLED");
            var line = Console.In.ReadToEnd();
            if (line.Length < 100 || line.Length > 30_000_000)
                throw new InvalidOperationException("NATIVE_TRANSPORT_INPUT_SIZE");
            var request = JsonSerializer.Deserialize<DeliveryInput>(line, new JsonSerializerOptions
                { PropertyNameCaseInsensitive = true }) ??
                throw new InvalidOperationException("NATIVE_TRANSPORT_INVALID_JSON");
            if (!Guid.TryParseExact(request.MailboxId,"D",out _) ||
                request.Username!=request.MailboxId ||
                request.Password.Length<20||request.Password.Length>512 ||
                request.Port!=(disposable?19993:31993) ||
                request.Host!=(disposable?"127.0.0.1":"imap") ||
                request.TlsCertificateSha256.Length!=64 ||
                !request.TlsCertificateSha256.All(c=>char.IsAsciiHexDigit(c)) ||
                !request.TlsCertificateSha256.Equals(
                    request.TlsCertificateSha256.ToLowerInvariant(),StringComparison.Ordinal))
                throw new InvalidOperationException("NATIVE_TRANSPORT_INVALID_SCOPE");
            var syncOnly = request.Operation == "SYNC_INBOX";
            if(request.Operation is not null && !syncOnly)
                throw new InvalidOperationException("NATIVE_TRANSPORT_OPERATION_HOLD");
            byte[]? expected = null;
            MimeMessage? msg = null;
            if(!syncOnly)
            {
                var raw = Convert.FromBase64String(request.RawMimeBase64);
                if (raw.Length is < 1 or > 20_000_000)
                    throw new InvalidOperationException("NATIVE_TRANSPORT_RAW_TOO_LARGE");
                expected = SHA256.HashData(raw);
                using var source = new MemoryStream(raw,false);
                msg=MimeMessage.Load(source);
            }
            using var client=new ImapClient { Timeout=30000 };
            client.ServerCertificateValidationCallback=(_,remote,_,_) =>
            {
                if(remote is null)return false;
                using var actual=new X509Certificate2(remote);
                if(DateTime.UtcNow < actual.NotBefore.ToUniversalTime() ||
                   DateTime.UtcNow > actual.NotAfter.ToUniversalTime())return false;
                return CryptographicOperations.FixedTimeEquals(
                    actual.GetCertHash(HashAlgorithmName.SHA256),
                    Convert.FromHexString(request.TlsCertificateSha256));
            };
            client.Connect(request.Host,request.Port,SecureSocketOptions.SslOnConnect);
            if(!client.IsSecure)throw new InvalidOperationException("NATIVE_TRANSPORT_TLS_HOLD");
            client.Authenticate(request.Username,request.Password);
            if(!client.IsAuthenticated)throw new InvalidOperationException("NATIVE_TRANSPORT_AUTH_HOLD");
            var inbox=client.Inbox;
            inbox.Open(syncOnly ? FolderAccess.ReadOnly : FolderAccess.ReadWrite);
            if(syncOnly)
            {
                if(inbox.Access!=FolderAccess.ReadOnly || inbox.UidValidity==0)
                    throw new InvalidOperationException("NATIVE_TRANSPORT_SYNC_HOLD");
                Console.Out.WriteLine(JsonSerializer.Serialize(new {
                    synced=true,uidValidity=inbox.UidValidity
                }));
                return 0;
            }
            if(inbox.Access!=FolderAccess.ReadWrite || msg is null)
                throw new InvalidOperationException("NATIVE_TRANSPORT_NOT_WRITABLE");
            var uid=inbox.Append(msg,MessageFlags.None);
            if(!uid.HasValue || uid.Value.Id==0 || inbox.UidValidity==0)
                throw new InvalidOperationException("NATIVE_TRANSPORT_UIDPLUS_REQUIRED");
            using var returned=inbox.GetStream(uid.Value);
            using var buffer=new MemoryStream();
            returned.CopyTo(buffer);
            if(!CryptographicOperations.FixedTimeEquals(expected,SHA256.HashData(buffer.ToArray())))
                throw new InvalidOperationException("NATIVE_TRANSPORT_RAW_DIGEST_MISMATCH");
            Console.Out.WriteLine(JsonSerializer.Serialize(new {
                uid=uid.Value.Id,uidValidity=inbox.UidValidity
            }));
            return 0;
        }
        catch(InvalidOperationException ex) when (ex.Message.StartsWith(
            "NATIVE_TRANSPORT_",StringComparison.Ordinal))
        {
            Console.Error.WriteLine(ex.Message);
            return 78;
        }
        catch
        {
            Console.Error.WriteLine("NATIVE_TRANSPORT_UNCERTAIN_ACK_HOLD");
            return 78;
        }
    }
}
