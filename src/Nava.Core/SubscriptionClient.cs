using System.Net;
using System.Net.Http.Headers;
using System.Text;

namespace Nava.Core;

public sealed class SubscriptionClient : IDisposable
{
    private readonly HttpClient _client = new(new SocketsHttpHandler { AllowAutoRedirect = false, AutomaticDecompression = DecompressionMethods.All }) { Timeout = TimeSpan.FromSeconds(30) };
    public async Task<ImportResult> FetchAsync(string url, CancellationToken cancellationToken = default)
    {
        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != "https" || uri.UserInfo.Length > 0)
            throw new FormatException("Subscription links must use HTTPS and must not contain a username/password.");
        for (var redirects = 0; redirects < 5; redirects++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.UserAgent.ParseAdd("Nava/1.0 (Windows; V2Ray client)");
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/plain"));
            using var response = await _client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            if ((int)response.StatusCode is >= 300 and < 400)
            {
                var next = response.Headers.Location ?? throw new HttpRequestException("Subscription redirect has no address.");
                uri = next.IsAbsoluteUri ? next : new Uri(uri, next);
                if (uri.Scheme != "https" || uri.UserInfo.Length > 0) throw new HttpRequestException("Subscription attempted an insecure redirect.");
                continue;
            }
            if (!response.IsSuccessStatusCode) throw new HttpRequestException($"Subscription server returned HTTP {(int)response.StatusCode}.");
            if (response.Content.Headers.ContentLength > ShareLinkParser.MaxImportBytes) throw new HttpRequestException("Subscription exceeds 4 MB.");
            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using var memory = new MemoryStream();
            var buffer = new byte[8192];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, cancellationToken);
                if (read == 0) break;
                if (memory.Length + read > ShareLinkParser.MaxImportBytes) throw new HttpRequestException("Subscription exceeds 4 MB.");
                memory.Write(buffer, 0, read);
            }
            return ShareLinkParser.Parse(Encoding.UTF8.GetString(memory.ToArray()));
        }
        throw new HttpRequestException("Subscription redirected too many times.");
    }
    public void Dispose() => _client.Dispose();
}
