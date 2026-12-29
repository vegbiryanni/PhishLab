/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';

it('includes the theme bootstrap and bundled fonts in the deployment image', () => {
  expect(readFileSync('Dockerfile', 'utf8')).toContain('COPY public ./public');
});

it('publishes the UI on loopback by default', () => {
  expect(readFileSync('../docker-compose.yml', 'utf8')).toContain('${FRONTEND_BIND:-127.0.0.1}:${FRONTEND_PORT:-8080}:80');
});

it('keeps evidence searches out of container access logs', () => {
  const proxy = readFileSync('nginx.conf', 'utf8');
  expect(proxy).toContain('access_log off;');
  expect(proxy.indexOf('access_log off;')).toBeLessThan(proxy.indexOf('location '));
  expect(readFileSync('../backend/Dockerfile', 'utf8')).toContain('"--no-access-log"');
});
