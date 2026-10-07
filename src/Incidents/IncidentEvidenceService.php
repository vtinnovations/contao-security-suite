<?php

/*
 * Contao Security Suite
 *
 * Package: vtinnovations/contao-security-suite
 * Copyright: V&T Innovations Team
 * Licence: proprietary
 * Website: https://www.v-t.one
 */

declare(strict_types=1);

namespace Vtinnovations\ContaoSecuritySuite\Incidents;

use Vtinnovations\ContaoSecuritySuite\Clock\Clock;
use Vtinnovations\ContaoSecuritySuite\Persistence\EventCriteria;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;
use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Protection\BackendSessionRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ExternalEnforcementService;
use Vtinnovations\ContaoSecuritySuite\Protection\IpBlockRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\SourceReputationRepository;
use Vtinnovations\ContaoSecuritySuite\Protection\ThreatIntelligenceService;
use Vtinnovations\ContaoSecuritySuite\Protection\DistributedAttackDetector;

/** Builds bounded, secret-free incident evidence from aggregated persistence. */
final class IncidentEvidenceService
{
    public function __construct(
        private readonly Clock $clock,
        private readonly SecurityEventRepository $events,
        private readonly SourceReputationRepository $reputation,
        private readonly IpBlockRepository $blocks,
        private readonly BackendSessionRepository $sessions,
        private readonly ExternalEnforcementService $external,
        private readonly ThreatIntelligenceService $intelligence,
        private readonly ?\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy $entitlement = null,
        private readonly ?DistributedAttackDetector $distributed = null,
    ) {
    }

    /** Incident evidence export is Pro, in every format and whichever caller reaches it (null = not gated). */
    private function mustBePro(): void
    {
        $this->entitlement?->mustAllow(\Vtinnovations\ContaoSecuritySuite\Edition\EntitlementPolicy::SECURITY_MODULES);
    }

    /** @return array<string,mixed> */
    public function report(string $ip, \DateTimeImmutable $from, \DateTimeImmutable $to): array
    {
        $this->mustBePro();
        $criteria = new EventCriteria(range: 'custom', from: $from, to: $to, ip: $ip, sort: 'oldest', perPage: EventCriteria::EXPORT_CAP);
        $events = [];
        foreach ($this->events->stream($criteria, 5000) as $event) {
            $events[] = [
                'id' => $event->id, 'type' => $event->type->value, 'severity' => $event->severity->value,
                'first_seen' => $event->firstSeen->format(DATE_ATOM), 'last_seen' => $event->lastSeen->format(DATE_ATOM),
                'occurrences' => $event->occurrences, 'username' => $event->username, 'ip' => $event->ip,
                'context' => $event->context, 'title' => $event->title, 'metadata' => $event->metadata,
            ];
        }

        $profile = $this->reputation->find($ip);
        $blocks = array_values(array_filter(
            $this->blocks->recentBlocks($from, 200),
            static fn ($block): bool => $block->ip === $ip && $block->createdAt <= $to->getTimestamp(),
        ));
        $sessions = array_values(array_filter($this->sessions->active(200), static fn ($session): bool => $session->ip === $ip));

        return [
            'generated_at' => $this->clock->now()->format(DATE_ATOM),
            'source' => ['ip' => $ip, 'from' => $from->format(DATE_ATOM), 'to' => $to->format(DATE_ATOM)],
            'reputation' => null === $profile ? null : [
                'first_seen' => $profile->firstSeen, 'last_seen' => $profile->lastSeen, 'risk_score' => $profile->riskScore,
                'backend_failures' => $profile->backendFailures, 'password_sprays' => $profile->passwordSprays,
                'path_probes' => $profile->pathProbes, 'blocked_attempts' => $profile->blockedAttempts,
                'frontend_abuse_events' => $profile->frontendAbuseEvents, 'dangerous_upload_attempts' => $profile->dangerousUploadAttempts,
                'automatic_blocks' => $profile->automaticBlocks, 'last_reason' => $profile->lastReason,
                'targeted_usernames' => $profile->targetedUsernames, 'probe_signatures' => $profile->probeSignatures,
            ],
            'events' => $events,
            'distributed_campaigns' => array_map(static fn ($campaign): array => [
                'type' => $campaign->type, 'target_category' => $campaign->targetCategory,
                'attempts' => $campaign->attempts, 'distinct_sources' => $campaign->distinctSources,
                'distinct_targets' => $campaign->distinctTargets, 'distinct_networks' => $campaign->distinctNetworks,
                'first_seen' => date(DATE_ATOM, $campaign->firstSeen), 'last_seen' => date(DATE_ATOM, $campaign->lastSeen),
                'response' => $campaign->response,
            ], $this->distributed?->activeCampaigns(100) ?? []),
            'blocks' => array_map(static fn ($block): array => ['id' => $block->id, 'target' => $block->target(), 'status' => $block->status, 'reason' => $block->reason, 'created_at' => $block->createdAt, 'expires_at' => $block->expiresAt], $blocks),
            'sessions' => array_map(static fn ($session): array => ['id' => $session->id, 'username' => $session->username, 'login_at' => $session->loginAt, 'last_activity_at' => $session->lastActivityAt, 'ip' => $session->ip, 'risk_score' => $session->riskScore, 'suspicious' => $session->suspicious, 'challenge_required' => $session->challengeRequired, 'challenge_passed' => $session->challengePassed, 'status' => $session->status()], $sessions),
            'external_enforcement' => array_map(static fn ($row): array => ['provider' => $row->provider, 'operation' => $row->operation, 'status' => $row->status, 'external_id_present' => null !== $row->externalId, 'expires_at' => $row->expiresAt, 'reason' => $row->reason, 'attempts' => $row->attempts], $this->external->forIps([$ip])),
            'threat_intelligence' => array_map(static fn ($row): array => ['provider' => $row->provider, 'status' => $row->status, 'abuse_confidence' => $row->abuseConfidence, 'asn' => $row->asn, 'organisation' => $row->organisation, 'country' => $row->country, 'tor' => $row->tor, 'fetched_at' => $row->fetchedAt, 'expires_at' => $row->expiresAt], $this->intelligence->forIps([$ip])),
        ];
    }

    public function csv(array $report): string
    {
        $this->mustBePro();
        $lines = [['section', 'type', 'time', 'severity', 'occurrences', 'title', 'details']];
        foreach ($report['events'] as $event) $lines[] = ['event', $event['type'], $event['last_seen'], $event['severity'], $event['occurrences'], $event['title'], json_encode($event['metadata'], JSON_UNESCAPED_SLASHES) ?: ''];
        foreach ($report['blocks'] as $block) $lines[] = ['block', $block['status'], date(DATE_ATOM, (int) $block['created_at']), '', '', $block['reason'], json_encode($block, JSON_UNESCAPED_SLASHES) ?: ''];
        foreach ($report['sessions'] as $session) $lines[] = ['session', $session['status'], date(DATE_ATOM, (int) $session['last_activity_at']), '', '', 'Backend session', json_encode($session, JSON_UNESCAPED_SLASHES) ?: ''];
        foreach ($report['distributed_campaigns'] ?? [] as $campaign) $lines[] = ['distributed_campaign', $campaign['type'], $campaign['last_seen'], '', $campaign['attempts'], 'Distributed attack campaign', json_encode($campaign, JSON_UNESCAPED_SLASHES) ?: ''];
        $out = '';
        foreach ($lines as $line) { $safe = array_map(static fn ($value): string => self::csvCell((string) $value), $line); $out .= implode(',', array_map(static fn (string $v): string => '"'.str_replace('"', '""', $v).'"', $safe))."\r\n"; }
        return $out;
    }

    public function recordExport(string $ip, string $format): void
    {
        $this->mustBePro();
        $this->events->recordProtectionEvent(EventType::EvidenceExported, Severity::Info, $ip, null, 'Incident evidence exported', ['format' => $format]);
    }

    public function html(array $report): string
    {
        $this->mustBePro();
        $safe = static fn (mixed $value): string => htmlspecialchars(is_scalar($value) || null === $value ? (string) $value : (json_encode($value, JSON_UNESCAPED_SLASHES) ?: ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $html = '<!doctype html><meta charset="utf-8"><title>Contao Security Suite incident evidence</title><h1>Incident evidence</h1><p>Source '.$safe($report['source']['ip']).' · '.$safe($report['source']['from']).' – '.$safe($report['source']['to']).'</p><h2>Events</h2><table><tr><th>Time</th><th>Severity</th><th>Type</th><th>Occurrences</th><th>Title</th></tr>';
        foreach ($report['events'] as $event) $html .= '<tr><td>'.$safe($event['last_seen']).'</td><td>'.$safe($event['severity']).'</td><td>'.$safe($event['type']).'</td><td>'.$safe($event['occurrences']).'</td><td>'.$safe($event['title']).'</td></tr>';
        return $html.'</table><h2>Distributed campaigns</h2><pre>'.$safe($report['distributed_campaigns'] ?? []).'</pre><h2>Reputation</h2><pre>'.$safe($report['reputation']).'</pre><h2>Protection actions</h2><pre>'.$safe(['blocks' => $report['blocks'], 'sessions' => $report['sessions'], 'external_enforcement' => $report['external_enforcement']]).'</pre>';
    }

    private static function csvCell(string $value): string
    {
        return '' !== $value && in_array($value[0], ['=', '+', '-', '@'], true) ? "'".$value : $value;
    }
}
