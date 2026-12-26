import { useQuery } from '@tanstack/react-query';
import { useParams } from 'react-router-dom';
import { KeyRound, ShieldAlert, ShieldCheck } from 'lucide-react';
import { api, errorMessage } from '../../lib/api';
import { humanize } from '../../lib/format';
import type { AuthProtocolView, AuthenticationTabResponse } from '../../types';
import { EmptyState, ErrorAlert, JsonBlock, LoadingState, Notice } from '../../components/ui';
import { FindingsPanel, UnverifiedHeaderNotice } from '../../components/shared';
import {
  AuthClaimBadge,
  AuthVerificationBadge,
  Panel,
  PanelHeader,
  describeAuthAlignment,
  describeAuthVerification,
} from './investigation-ui';

function ProtocolCard({ view }: { view: AuthProtocolView }) {
  const identityEntries = Object.entries(view.identity ?? {});
  const verification = describeAuthVerification(view.verification_status);

  return (
    <Panel aria-label={`${(view.protocol || 'auth').toUpperCase()} header claim`}>
      <div className="flex flex-wrap items-start justify-between gap-2 border-b border-line px-4 py-3">
        <div className="min-w-0">
          <h3 className="flex items-center gap-2 text-sm font-semibold uppercase tracking-wide text-fg">
            <KeyRound className="h-4 w-4 text-fg-muted" aria-hidden="true" /> {view.protocol}
          </h3>
          <p className="mt-1 text-2xs text-fg-muted">Source: {view.source || 'message headers'}</p>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          <AuthClaimBadge result={view.result} />
          <AuthVerificationBadge status={view.verification_status} />
        </div>
      </div>

      <div className="space-y-3 px-4 py-3.5">
        <p className="text-xs leading-relaxed text-fg-secondary">{view.explanation}</p>

        <dl className="grid gap-x-4 gap-y-2 text-xs sm:grid-cols-2">
          {identityEntries.map(([key, value]) => (
            <div key={key} className="min-w-0">
              <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">{humanize(key)}</dt>
              <dd className="mt-0.5 break-all font-mono text-2xs leading-relaxed text-fg-secondary">
                {value === null || value === undefined || value === ''
                  ? '—'
                  : typeof value === 'boolean'
                    ? value
                      ? 'Yes'
                      : 'No'
                    : String(value)}
              </dd>
            </div>
          ))}
          <div className="min-w-0">
            <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">Aligned with From</dt>
            <dd className="mt-0.5 text-2xs leading-relaxed text-fg-secondary">{describeAuthAlignment(view.aligned_with_from)}</dd>
          </div>
        </dl>

        <div className="rounded-control border border-line bg-inset px-3 py-2">
          <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">What the verification status means</p>
          <p className="mt-0.5 text-2xs leading-relaxed text-fg-secondary">{verification.description}</p>
        </div>

        {view.evidence ? (
          <div className="rounded-control border-l-2 border-medium bg-medium/10 px-3 py-2">
            <p className="text-2xs font-semibold uppercase tracking-label text-fg-secondary">Header evidence (unverified claim)</p>
            <p className="mt-0.5 break-all font-mono text-2xs leading-relaxed text-fg-secondary">{view.evidence}</p>
          </div>
        ) : null}
      </div>
    </Panel>
  );
}

export function AuthenticationTab() {
  const { investigationId } = useParams();
  const query = useQuery({
    queryKey: ['investigation-tab', investigationId, 'authentication'],
    queryFn: ({ signal }) => api.get<AuthenticationTabResponse>(`/investigations/${investigationId}/authentication`, signal),
    enabled: Boolean(investigationId),
  });

  if (query.isLoading) return <LoadingState label="Loading authentication analysis…" />;
  if (query.isError) return <ErrorAlert message={errorMessage(query.error)} onRetry={() => void query.refetch()} />;
  const data = query.data;
  if (!data) return null;

  if (!data.available) {
    return (
      <Panel aria-label="Authentication analysis unavailable">
        <div className="p-4 sm:p-5">
          <EmptyState
            title="Authentication header analysis is not available yet"
            description="SPF, DKIM and DMARC header claims will appear here once the authentication module has run for this investigation."
          />
        </div>
      </Panel>
    );
  }

  const summary = data.summary ?? {};
  const protocols = ['spf', 'dkim', 'dmarc']
    .map((key) => summary[key] as AuthProtocolView | undefined)
    .filter((view): view is AuthProtocolView => Boolean(view));
  const rawClaims = Object.entries(data.raw_claims ?? {});
  const claimCount = rawClaims.reduce((sum, [, values]) => sum + values.length, 0);
  const signatures = data.dkim_signatures ?? [];
  const limitations = data.verification_limitations ?? [];

  return (
    <div className="space-y-4">
      <Notice tone="amber" className="flex items-start gap-2.5">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-medium" aria-hidden="true" />
        <div className="min-w-0 space-y-1">
          <p>
            <strong>Header claims are not verification.</strong>{' '}
            {data.trust_notice ??
              'SPF, DKIM and DMARC results shown here were parsed from headers included in the uploaded message. PhishLab did not query DNS or gateway logs; these values can be forged and are discounted in the risk score.'}
          </p>
          <p className="text-fg-secondary">
            Each protocol card shows two separate labels: the <strong className="font-semibold text-fg">parsed header claim</strong> (for
            example “Header claim: pass”) and the <strong className="font-semibold text-fg">verification status</strong> recorded by the
            API (for example “Verification: Unverified header claim”). A parsed “pass” is never presented or scored as independent
            verification.
          </p>
        </div>
      </Notice>

      {protocols.length ? (
        <div className="grid gap-4 lg:grid-cols-3">
          {protocols.map((view) => (
            <ProtocolCard key={view.protocol} view={view} />
          ))}
        </div>
      ) : (
        <Panel aria-label="No authentication claims">
          <div className="p-4 sm:p-5">
            <EmptyState
              title="No authentication header claims found"
              description="No Authentication-Results or Received-SPF claims were found in the message headers."
            />
          </div>
        </Panel>
      )}

      <div className="grid gap-4 xl:grid-cols-2">
        <Panel aria-label="Raw authentication claims">
          <PanelHeader
            title="Raw claim strings"
            count={claimCount}
            description="Verbatim evidence read from the message's authentication headers, grouped by protocol. Values are unverified header text."
          />
          <div className="space-y-3 px-4 py-4 sm:px-5">
            {rawClaims.length ? (
              rawClaims.map(([protocol, values]) => (
                <div key={protocol}>
                  <p className="text-2xs font-semibold uppercase tracking-label text-fg-muted">{protocol}</p>
                  {values.length ? (
                    <ul className="mt-1 space-y-1">
                      {values.map((value, index) => (
                        <li
                          key={index}
                          className="break-all rounded-control border border-line bg-inset px-2.5 py-1.5 font-mono text-2xs leading-relaxed text-fg-secondary"
                        >
                          {value}
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-1 text-2xs text-fg-muted">No claim present.</p>
                  )}
                </div>
              ))
            ) : (
              <p className="text-xs text-fg-muted">No raw authentication claims were recorded.</p>
            )}
          </div>
        </Panel>

        <div className="space-y-4">
          <Panel aria-label="DKIM signatures">
            <PanelHeader
              title="DKIM signatures"
              count={signatures.length}
              description="Signature header facts parsed from the message. Cryptographic validation was not performed."
            />
            <div className="px-4 py-4 sm:px-5">
              {signatures.length ? (
                <div className="space-y-2">
                  {signatures.map((signature, index) => (
                    <div key={index} className="rounded-control border border-line bg-inset/60 p-3">
                      <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
                        {Object.entries(signature).map(([key, value]) => (
                          <div key={key} className={typeof value === 'string' && value.length > 40 ? 'col-span-2 min-w-0' : 'min-w-0'}>
                            <dt className="text-2xs font-semibold uppercase tracking-label text-fg-muted">{humanize(key)}</dt>
                            <dd className="mt-0.5 break-all font-mono text-2xs leading-relaxed text-fg-secondary">
                              {value === null || value === undefined || value === ''
                                ? '—'
                                : typeof value === 'boolean'
                                  ? value
                                    ? 'Yes'
                                    : 'No'
                                  : typeof value === 'object'
                                    ? JSON.stringify(value)
                                    : String(value)}
                            </dd>
                          </div>
                        ))}
                      </dl>
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-fg-muted">No DKIM-Signature header was present in the message.</p>
              )}
            </div>
          </Panel>

          <Panel aria-label="Verification limitations">
            <PanelHeader
              title="Verification limitations"
              aside={<ShieldCheck className="h-4 w-4 text-fg-muted" aria-hidden="true" />}
            />
            <div className="px-4 py-4 sm:px-5">
              <ul className="list-disc space-y-1.5 pl-5 text-xs leading-relaxed text-fg-secondary">
                {limitations.map((item, index) => (
                  <li key={index}>{item}</li>
                ))}
                <li>
                  Header-claim authentication findings are multiplied by the configured unverified factor (default 0.5) in the risk score.
                </li>
              </ul>
              <div className="mt-3">
                <JsonBlock
                  value={{ unverified_header_claims: rawClaims, raw_headers: data.raw_headers ?? [] }}
                  label="Technical claim details"
                />
              </div>
            </div>
          </Panel>
        </div>
      </div>

      <section aria-label="Authentication findings">
        <h2 className="mb-2 text-sm font-semibold text-fg">Authentication findings ({data.findings.length})</h2>
        <FindingsPanel
          findings={data.findings}
          emptyTitle="No authentication findings"
          emptyDescription="No SPF, DKIM or DMARC related rule produced a finding, or no authentication headers were present."
        />
      </section>

      <UnverifiedHeaderNotice />
    </div>
  );
}
