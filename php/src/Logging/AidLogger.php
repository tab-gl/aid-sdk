<?php

declare(strict_types=1);

namespace AceId\Logging;

/** Structured logger that redacts its context before the sink sees it. */
final class AidLogger
{
    public readonly bool $enabled;

    /** @param (\Closure(AidLogEntry): void)|null $sink */
    public function __construct(private readonly bool $debug = false, private readonly ?\Closure $sink = null)
    {
        $this->enabled = $sink !== null;
    }

    /**
     * Create a logger. Without a sink, debug mode writes to the PHP error log
     * and any other mode is silent.
     *
     * @param (\Closure(AidLogEntry): void)|null $logger
     */
    public static function create(bool $debug = false, ?\Closure $logger = null): self
    {
        if ($logger === null && $debug) {
            $logger = static function (AidLogEntry $entry): void {
                $context = $entry->context === null
                    ? ''
                    : ' ' . json_encode($entry->context, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
                error_log("[ace-id] {$entry->event}: {$entry->message}{$context}");
            };
        }
        return new self($debug, $logger);
    }

    /** @param array<array-key, mixed>|null $context */
    public function debug(string $event, string $message, ?array $context = null): void
    {
        if ($this->debug) {
            $this->emit('debug', $event, $message, $context);
        }
    }

    /** @param array<array-key, mixed>|null $context */
    public function info(string $event, string $message, ?array $context = null): void
    {
        $this->emit('info', $event, $message, $context);
    }

    /** @param array<array-key, mixed>|null $context */
    public function warn(string $event, string $message, ?array $context = null): void
    {
        $this->emit('warn', $event, $message, $context);
    }

    /** @param array<array-key, mixed>|null $context */
    public function error(string $event, string $message, ?array $context = null): void
    {
        $this->emit('error', $event, $message, $context);
    }

    /**
     * @param 'debug'|'info'|'warn'|'error' $level
     * @param array<array-key, mixed>|null $context
     */
    private function emit(string $level, string $event, string $message, ?array $context): void
    {
        if ($this->sink === null) {
            return;
        }
        try {
            ($this->sink)(new AidLogEntry(
                $level,
                $event,
                $message,
                (int) (microtime(true) * 1000),
                $context === null ? null : Redactor::redactArray($context),
            ));
        } catch (\Throwable) {
            // A broken log sink must not break sign-in.
        }
    }
}
