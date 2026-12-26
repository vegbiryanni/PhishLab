import {expect,it} from 'vitest';
const sources = import.meta.glob<string>(['./IocExplorerPage.tsx','./IndicatorDetailPage.tsx','./ThreatIntelligencePage.tsx'],{eager:true,query:'?raw',import:'default'});
it('keeps the three intelligence surfaces theme-aware and evidence inert',()=>{
  expect(Object.keys(sources)).toHaveLength(3);
  for(const source of Object.values(sources)){
    expect(source).not.toMatch(/theme-legacy-light|\b(?:text|bg|border|ring)-(?:white|black|[a-z]+-\d{2,3})\b/);
    expect(source).not.toMatch(/dangerouslySetInnerHTML|\.innerHTML\s*=|<iframe|<img|window\.open|href=\{/);
    expect(source).toContain('table-wrap');
  }
});
