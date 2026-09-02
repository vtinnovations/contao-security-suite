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

namespace Vtinnovations\ContaoSecuritySuite\Issues;

use Vtinnovations\ContaoSecuritySuite\Enum\EventType;
use Vtinnovations\ContaoSecuritySuite\Enum\FindingStatus;
use Vtinnovations\ContaoSecuritySuite\Enum\Severity;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRecord;
use Vtinnovations\ContaoSecuritySuite\Persistence\FindingRepository;
use Vtinnovations\ContaoSecuritySuite\Persistence\SecurityEventRepository;

/**
 * Write side of the Security Issues screen: the deliberate administrator
 * decisions on a finding.
 *
 *  - {@see self::ignore()}     hide / deprioritise, optional reason
 *  - {@see self::acceptRisk()} accept the risk, reason required, optional expiry
 *  - {@see self::reopen()}     bring an ignored / accepted / resolved finding back to Open
 *
 * Every action is validated, persisted with actor + timestamp + history (via the
 * repository) and recorded as its own security/audit event (#40). It never
 * touches site configuration — only the finding's own status.
 */
final class FindingActionService
{
    public const ACTIONS = ['ignore', 'accept-risk', 'reopen'];

    public function __construct(
        private readonly FindingRepository $findings,
        private readonly SecurityEventRepository $events,
    ) {
    }

    public function ignore(int $findingId, string $actor, ?string $reason): FindingRecord
    {
        $before = $this->require($findingId);

        $after = $this->findings->applyManualStatus($findingId, FindingStatus::Ignored, $actor, $reason)
            ?? throw FindingActionException::notFound($findingId);

        $this->audit(EventType::FindingIgnored, Severity::Info, $after, $actor, $reason, $before->status);

        return $after;
    }

    public function acceptRisk(int $findingId, string $actor, ?string $reason, ?\DateTimeImmutable $until): FindingRecord
    {
        $reason = null !== $reason ? trim($reason) : '';

        if ('' === $reason) {
            throw FindingActionException::reasonRequired();
        }

        $before = $this->require($findingId);

        $after = $this->findings->applyManualStatus($findingId, FindingStatus::RiskAccepted, $actor, $reason, $until)
            ?? throw FindingActionException::notFound($findingId);

        $note = null !== $until ? $reason.' (until '.$until->format('Y-m-d').')' : $reason;
        $this->audit(EventType::FindingRiskAccepted, Severity::Warning, $after, $actor, $note, $before->status);

        return $after;
    }

    public function reopen(int $findingId, string $actor, ?string $reason): FindingRecord
    {
        $before = $this->require($findingId);

        if (FindingStatus::Open === $before->status || FindingStatus::RemediationPending === $before->status) {
            throw FindingActionException::illegalTransition($before->status->value, FindingStatus::Open->value);
        }

        $after = $this->findings->applyManualStatus($findingId, FindingStatus::Open, $actor, $reason)
            ?? throw FindingActionException::notFound($findingId);

        $this->audit(EventType::FindingReopened, Severity::Info, $after, $actor, $reason, $before->status);

        return $after;
    }

    private function require(int $findingId): FindingRecord
    {
        return $this->findings->find($findingId) ?? throw FindingActionException::notFound($findingId);
    }

    private function audit(EventType $type, Severity $severity, FindingRecord $finding, string $actor, ?string $reason, FindingStatus $from): void
    {
        $verb = match ($type) {
            EventType::FindingIgnored => 'ignored',
            EventType::FindingRiskAccepted => 'risk accepted',
            EventType::FindingReopened => 'reopened',
            default => 'changed',
        };

        $this->events->recordEvent(
            $type,
            $severity,
            'info',
            'security_suite',
            \sprintf('Finding %s by %s: %s', $verb, $actor, $finding->title),
            array_filter([
                'actor' => $actor,
                'checkKey' => $finding->checkKey,
                'findingId' => $finding->id,
                'fromStatus' => $from->value,
                'toStatus' => $finding->status->value,
                'reason' => null !== $reason && '' !== trim($reason) ? mb_substr(trim($reason), 0, 500) : null,
            ], static fn ($v): bool => null !== $v),
        );
    }
}
