import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Routes, Route } from 'react-router-dom';
import { afterEach, beforeAll, expect, it, vi } from 'vitest';
import { AuthContext } from '../lib/auth-context';
import { api, ApiError } from '../lib/api';
import { makeAuth, installDomStubs } from './investigation/workspace-test-utils';
import { makeDetailResponse, makeTypesResponse, DOMAIN_INDICATOR, deferred, makeEnrichmentResult, makeTiResult } from '../test/intel-fixtures';
import { IndicatorDetailPage } from './IndicatorDetailPage';

beforeAll(installDomStubs);
afterEach(() => vi.restoreAllMocks());
function mount(role: 'admin'|'analyst'|'viewer', detail = makeDetailResponse(), unavailable = false) {
  const client = new QueryClient({defaultOptions:{queries:{retry:false}}});
  const get = vi.spyOn(api,'get').mockImplementation(async path => {
    if(path === '/indicators/types' && unavailable) throw new Error('Coverage unavailable');
    return (path === '/indicators/types' ? makeTypesResponse() : detail) as any;
  });
  render(<QueryClientProvider client={client}><AuthContext.Provider value={makeAuth(role)}>
    <MemoryRouter initialEntries={['/iocs/'+detail.indicator.id]}><Routes>
      <Route path="/iocs/:indicatorId" element={<IndicatorDetailPage />} />
    </Routes></MemoryRouter>
  </AuthContext.Provider></QueryClientProvider>);
  return get;
}
it('separates investigation links from ordered provider evidence and protects linked records',async()=>{
  mount('admin');
  expect(await screen.findByText('PHL-2026-000010')).toHaveAttribute('href','/investigations/inv-1');
  expect(screen.getByLabelText('Local evidence')).toHaveTextContent('Attachment Analyzer');
  expect(screen.getByLabelText('External intelligence')).toHaveTextContent(/DNS.*SERVFAIL.*URLhaus.*Malicious/);
  expect(document.querySelector('img,script')).toBeNull();
  expect(screen.getByText('Delete')).toBeDisabled();
  expect(screen.getByText('Indicator risk')).toBeVisible();
});
it('keeps missing evidence distinct from a verdict for viewers',async()=>{
  mount('viewer',makeDetailResponse({investigations:[],intelligence_results:[]}));
  expect(await screen.findByText('No local investigation links')).toBeVisible();
  expect(screen.getByText('No external provider results stored')).toBeVisible();
  expect(screen.queryByRole('button',{name:/Enrich|Delete/})).toBeNull();
});
it('keeps the latest provider failure visible and preserves older results on demand',async()=>{
  mount('viewer',makeDetailResponse({intelligence_results:[
    makeTiResult({id:'older',summary:'Earlier listing'}),
    makeTiResult({id:'newer',lookup_timestamp:'2026-12-25T12:00:00Z',status:'error',verdict:'unknown',summary:'Provider timeout'}),
  ]}));
  expect(await screen.findByText('Provider timeout')).toBeVisible();
  expect(screen.getByText('Earlier listing')).not.toBeVisible();
  fireEvent.click(screen.getByText('Earlier stored results (1)'));
  expect(screen.getByText('Earlier listing')).toBeVisible();
});
it('allows reselecting providers, renews consent and refreshes after one submission',async()=>{
  const pending=deferred<ReturnType<typeof makeEnrichmentResult>>();
  const post=vi.spyOn(api,'post').mockReturnValue(pending.promise);
  const get=mount('analyst',makeDetailResponse({indicator:DOMAIN_INDICATOR}));
  fireEvent.click(await screen.findByText('Enrich with threat intel'));
  const consent=await screen.findByLabelText(/I consent/);
  await screen.findByLabelText('DNS');
  fireEvent.click(consent);
  for(const name of ['DNS','URLhaus','RDAP']) fireEvent.click(screen.getByLabelText(name));
  expect(consent).not.toBeChecked();
  expect(screen.getByText('Run lookup')).toBeDisabled();
  fireEvent.click(screen.getByLabelText('DNS'));
  fireEvent.click(consent);
  const run=screen.getByText('Run lookup');
  fireEvent.click(run);
  fireEvent.click(run);
  await waitFor(()=>expect(post).toHaveBeenCalledTimes(1));
  expect(post).toHaveBeenCalledWith('/indicators/ind-domain/enrich',expect.objectContaining({providers:['dns'],consent:true}));
  pending.resolve(makeEnrichmentResult({results:[]}));
  await waitFor(()=>expect(get.mock.calls.filter(([p])=>p==='/indicators/ind-domain')).toHaveLength(2));
  expect(consent).not.toBeChecked();
});
it('blocks consent when provider discovery fails',async()=>{
  mount('analyst',makeDetailResponse(),true);
  fireEvent.click(await screen.findByText('Enrich with threat intel'));
  expect(await screen.findByLabelText(/I consent/)).toBeDisabled();
});
it('provides a route back for missing records',async()=>{
  const get=mount('analyst');
  get.mockRejectedValue(new ApiError(404,'missing','Missing record'));
  fireEvent.click(await screen.findByText('Refresh'));
  expect(await screen.findByText('Back to IOC Explorer')).toHaveAttribute('href','/iocs');
});
