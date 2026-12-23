<?php

declare(strict_types=1);

namespace AceId\Http;

use AceId\Errors\AidError;
use AceId\Errors\AidNetworkError;
use AceId\Internal\HostPolicy;
use AceId\Internal\Url;
use AceId\Redirect;

/**
 * Default transport, built on ext-curl.
 *
 * It resolves the host once, checks every address, and connects to the address
 * it checked, so a second DNS answer cannot redirect the request (DNS
 * rebinding). Proxy settings from the environment are ignored because a proxy
 * would resolve the host again. Inject a {@see TransportInterface} to use one.
 */
final class CurlTransport implements TransportInterface
{
    /** @var \Closure(string): list<string> */
    private readonly \Closure $resolver;

    /** @param (\Closure(string): list<string>)|null $resolver maps a host name to its IP addresses */
    public function __construct(?\Closure $resolver = null)
    {
        $this->resolver = $resolver ?? self::systemResolver(...);
    }

    public function send(
        string $method,
        string $url,
        #[\SensitiveParameter] array $headers,
        #[\SensitiveParameter] ?string $body,
        float $timeoutSeconds,
        int $maxBytes,
    ): HttpResponse {
        if ($method === '') {
            throw new AidNetworkError('Request method is empty');
        }
        $target = Url::parse($url);
        if ($url === '' || $target === null || HostPolicy::isObfuscated($url) || !in_array($target->scheme, ['https', 'http'], true)) {
            throw new AidNetworkError('Request URL is invalid or contains a non-canonical host');
        }
        $address = $this->resolve($target->host);

        $lines = [];
        foreach ($headers as $name => $value) {
            if (preg_match('/[\x00\r\n]/', $name . $value) === 1) {
                throw new AidNetworkError('Request header contains a control character');
            }
            $lines[] = "{$name}: {$value}";
        }

        $responseHeaders = [];
        $received = '';
        $tooLarge = false;
        $handle = curl_init();
        $options = [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_RESOLVE => ["{$target->host}:{$target->effectivePort()}:{$address}"],
            CURLOPT_PROXY => '',
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_TIMEOUT_MS => max(1, (int) ($timeoutSeconds * 1000)),
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_HEADERFUNCTION => static function (\CurlHandle $handle, string $line) use (&$responseHeaders): int {
                if (str_starts_with($line, 'HTTP/')) {
                    // A new status line follows an interim 1xx response.
                    $responseHeaders = [];
                } elseif (str_contains($line, ':')) {
                    [$name, $value] = explode(':', $line, 2);
                    $responseHeaders[strtolower(trim($name))] = trim($value);
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function (
                \CurlHandle $handle,
                string $chunk,
            ) use (&$received, &$tooLarge, $maxBytes): int {
                if (strlen($received) + strlen($chunk) > $maxBytes) {
                    $tooLarge = true;
                    return 0; // Makes cURL abort the transfer.
                }
                $received .= $chunk;
                return strlen($chunk);
            },
        ];
        if ($body !== null) {
            $options[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($handle, $options);
        $ok = curl_exec($handle);
        if ($tooLarge) {
            throw new ResponseSizeException($maxBytes);
        }
        if ($ok === false) {
            // The cURL message can repeat the URL, so report only the error name.
            throw new AidNetworkError('HTTP request failed: ' . curl_strerror(curl_errno($handle)));
        }
        return new HttpResponse((int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE), $responseHeaders, $received);
    }

    /** @throws AidError when the host does not resolve or resolves to a prohibited address */
    private function resolve(string $host): string
    {
        $bare = trim($host, '[]');
        $addresses = filter_var($bare, FILTER_VALIDATE_IP) !== false ? [$bare] : ($this->resolver)($bare);
        if ($addresses === []) {
            throw new AidNetworkError("Failed to resolve host \"{$bare}\"");
        }
        Redirect::validateResolvedHostAddresses($bare, $addresses);
        $address = $addresses[0];
        return str_contains($address, ':') ? "[{$address}]" : $address;
    }

    /** @return list<string> */
    private static function systemResolver(string $host): array
    {
        // gethostbynamel() reads the hosts file but returns IPv4 only.
        $addresses = gethostbynamel($host) ?: [];
        foreach (@dns_get_record($host, DNS_AAAA) ?: [] as $record) {
            if (is_string($record['ipv6'] ?? null)) {
                $addresses[] = $record['ipv6'];
            }
        }
        return $addresses;
    }
}
