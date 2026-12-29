using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using MailKit;
using MailKit.Net.Imap;
using MailKit.Search;
using MailKit.Security;

// Production transport collector only. Neither this output nor its process
// environment establishes a durable SQL, QRESYNC or signing witness.
internal sealed record Request(
    string MailboxId, string ObserverUsername, string ObserverPassword,
    string TlsCertificateSha256, string[] Folders,
    Dictionary<string, QResyncPrevious>? Previous);
internal sealed record QResyncPrevious(
    uint UidValidity, ulong HighestModSeq, uint[] KnownUids);
internal sealed record Copy(uint Uid, string MimeSha256, string[] Flags);
internal sealed record Folder(string Name, uint UidValidity,
    ulong HighestModSeq, Copy[] Copies,
    uint[] VanishedEarlierUids, bool QresyncResumeObserved);
internal static class Program
{
    private static void Hold(bool condition, string reason)
    { if (!condition) throw new InvalidOperationException("OBSERVER_" + reason); }
    static int Main()
    {
        try
        {
            Hold(OperatingSystem.IsLinux() &&
                Environment.GetEnvironmentVariable("NODE_ENV") == "production" &&
                Environment.GetEnvironmentVariable("HLP274_RELEASE_TICKET") == "HLP-274" &&
                Environment.GetEnvironmentVariable("HLP274_NATIVE_OBSERVER_COORDINATOR_VERIFIED") == "1" &&
                Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" &&
                Environment.GetEnvironmentVariable("HLP251_NATIVE_SANDBOX_MODE") is null,
                "RUNTIME_DISABLED");
            var input = Console.In.ReadToEnd();
            Hold(input.Length is >= 120 and <= 16384, "BAD_INPUT_SIZE");
            var r = JsonSerializer.Deserialize<Request>(input,
                new JsonSerializerOptions { PropertyNameCaseInsensitive = true }) ??
                throw new InvalidOperationException("OBSERVER_INVALID_REQUEST");
            Hold(Guid.TryParseExact(r.MailboxId, "D", out _) &&
                r.MailboxId == r.MailboxId.ToLowerInvariant() &&
                r.ObserverUsername == "hlp274-observer-" + r.MailboxId &&
                r.ObserverPassword is not null &&
                r.ObserverPassword.Length is >= 20 and <= 512 &&
                !r.ObserverPassword.Any(char.IsWhiteSpace) &&
                r.TlsCertificateSha256 is not null &&
                r.TlsCertificateSha256.Length == 64 &&
                r.TlsCertificateSha256.All(c => c is >= '0' and <= '9' or >= 'a' and <= 'f') &&
                r.Folders is not null && r.Folders.Length is >= 1 and <= 128 &&
                r.Folders.Contains("INBOX", StringComparer.Ordinal) &&
                r.Folders.Distinct(StringComparer.Ordinal).Count() == r.Folders.Length &&
                r.Folders.All(ValidFolder), "SCOPE_HOLD");
            if (r.Previous is not null)
            {
                Hold(r.Previous.Count == r.Folders!.Length &&
                    r.Previous.Keys.All(r.Folders.Contains), "QRESYNC_SCOPE_HOLD");
                foreach (var old in r.Previous.Values)
                    Hold(old is not null && old.UidValidity > 0 &&
                        old.HighestModSeq > 0 && old.KnownUids is not null &&
                        old.KnownUids.Length <= 10000 &&
                        old.KnownUids.All(uid => uid > 0) &&
                        old.KnownUids.Distinct().Count() == old.KnownUids.Length,
                        "QRESYNC_CHECKPOINT_HOLD");
            }
            var pin = Convert.FromHexString(r.TlsCertificateSha256!);
            using var client = new ImapClient { Timeout = 30000 };
            client.ServerCertificateValidationCallback = (_, raw, _, _) =>
            {
                if (raw is null) return false;
                using var certificate = new X509Certificate2(raw);
                return DateTime.UtcNow >= certificate.NotBefore.ToUniversalTime() &&
                    DateTime.UtcNow <= certificate.NotAfter.ToUniversalTime() &&
                    CryptographicOperations.FixedTimeEquals(
                        certificate.GetCertHash(HashAlgorithmName.SHA256), pin);
            };
            client.Connect("imap", 31993, SecureSocketOptions.SslOnConnect);
            client.Authenticate(r.ObserverUsername, r.ObserverPassword!);
            Hold(client.IsSecure && client.IsAuthenticated &&
                client.Capabilities.HasFlag(ImapCapabilities.Acl), "TLS_ACL_HOLD");
            if (r.Previous is not null)
            {
                Hold(client.Capabilities.HasFlag(ImapCapabilities.QuickResync),
                    "QRESYNC_NOT_SUPPORTED");
                client.EnableQuickResync();
            }
            var output = new List<Folder>();
            var total = 0;
            foreach (var name in r.Folders!)
            {
                var folder = name == "INBOX" ? client.Inbox : FindFolder(client, name);
                var previous = r.Previous is null ? null : r.Previous[name];
                var vanished = new HashSet<uint>();
                var unexpectedVanish = false;
                if (previous is not null)
                {
                    folder.MessagesVanished += (_, ev) => {
                        if (!ev.Earlier) unexpectedVanish = true;
                        else foreach (var item in ev.UniqueIds) vanished.Add(item.Id);
                    };
                    folder.Open(FolderAccess.ReadOnly, previous.UidValidity,
                        previous.HighestModSeq,
                        previous.KnownUids.Select(id => new UniqueId(id)).ToList());
                }
                else folder.Open(FolderAccess.ReadOnly);
                Hold(folder.Access == FolderAccess.ReadOnly && folder.UidValidity != 0 &&
                    folder.GetMyAccessRights().ToString().All(ch => ch is 'l' or 'r'),
                    "READONLY_ACL_HOLD");
                if (previous is not null)
                    Hold(!unexpectedVanish && folder.UidValidity == previous.UidValidity &&
                         folder.HighestModSeq >= previous.HighestModSeq,
                        "QRESYNC_GENERATION_HOLD");
                var before = folder.Search(SearchQuery.All);
                total += before.Count;
                Hold(total <= 10000, "MESSAGE_LIMIT");
                IList<IMessageSummary> summaries = before.Count == 0 ?
                    new List<IMessageSummary>() :
                    folder.Fetch(before, MessageSummaryItems.UniqueId | MessageSummaryItems.Flags);
                Hold(summaries.Count == before.Count, "INCOMPLETE_FETCH");
                var copies = new List<Copy>();
                foreach (var row in summaries)
                {
                    Hold(row.UniqueId.Id != 0 && before.Contains(row.UniqueId),
                        "INVALID_UID");
                    using var raw = folder.GetStream(row.UniqueId);
                    using var buffer = new MemoryStream();
                    var chunk = new byte[65536];
                    int count;
                    while ((count = raw.Read(chunk)) > 0)
                    {
                        Hold(buffer.Length + count <= 20000000, "MIME_LIMIT");
                        buffer.Write(chunk, 0, count);
                    }
                    var flags = row.Flags ?? MessageFlags.None;
                    var known = new List<string>();
                    if ((flags & MessageFlags.Seen) != 0) known.Add("\\Seen");
                    if ((flags & MessageFlags.Flagged) != 0) known.Add("\\Flagged");
                    if ((flags & MessageFlags.Answered) != 0) known.Add("\\Answered");
                    if ((flags & MessageFlags.Deleted) != 0) known.Add("\\Deleted");
                    if ((flags & MessageFlags.Draft) != 0) known.Add("\\Draft");
                    copies.Add(new(row.UniqueId.Id,
                        Convert.ToHexString(SHA256.HashData(buffer.ToArray())).ToLowerInvariant(),
                        known.Order(StringComparer.Ordinal).ToArray()));
                }
                var after = folder.Search(SearchQuery.All);
                Hold(before.Select(u => u.Id).SequenceEqual(after.Select(u => u.Id)) &&
                    copies.Select(c => c.Uid).Distinct().Count() == copies.Count &&
                    folder.UidValidity != 0, "CONCURRENT_CHANGE_HOLD");
                if (previous is not null)
                {
                    var missing = previous.KnownUids.Except(after.Select(uid => uid.Id))
                        .ToHashSet();
                    Hold(!unexpectedVanish && missing.SetEquals(vanished) &&
                         !vanished.Overlaps(after.Select(uid => uid.Id)),
                         "QRESYNC_VANISHED_INCOMPLETE_HOLD");
                }
                output.Add(new(name, folder.UidValidity, folder.HighestModSeq,
                    copies.OrderBy(c => c.Uid).ToArray(),
                    vanished.Order().ToArray(), previous is not null));
                folder.Close();
            }
            client.Disconnect(true);
            Console.WriteLine(JsonSerializer.Serialize(new {
                Marker = "HLP274_UNATTESTED_READONLY_NATIVE_BASELINE_V1",
                MailboxId = r.MailboxId, Folders = output,
                QresyncContinuityVerified = false, SqlOwnershipVerified = false,
                CanAuthorizeNativeWrites = false
            }));
            return 0;
        }
        catch (InvalidOperationException e) when (e.Message.StartsWith("OBSERVER_", StringComparison.Ordinal))
        { Console.Error.WriteLine(e.Message); return 78; }
        catch { Console.Error.WriteLine("OBSERVER_UNCERTAIN_HOLD"); return 78; }
    }
    private static bool ValidFolder(string? name) =>
        !string.IsNullOrEmpty(name) && name.Length <= 128 &&
        !name.Contains("..", StringComparison.Ordinal) &&
        !name.Contains("//", StringComparison.Ordinal) &&
        !name.EndsWith('/') &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or '/') &&
        (!name.StartsWith("inbox", StringComparison.OrdinalIgnoreCase) ||
         name.StartsWith("INBOX", StringComparison.Ordinal));
    private static IMailFolder FindFolder(ImapClient client, string path)
    {
        var folder = client.GetFolder(client.PersonalNamespaces[0]);
        foreach (var part in path.Split('/')) folder = folder.GetSubfolder(part);
        return folder;
    }
}
