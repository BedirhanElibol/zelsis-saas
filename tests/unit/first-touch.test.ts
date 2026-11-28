import { test } from 'node:test';
import assert from 'node:assert/strict';
import { currentFirstTouchSource } from '../../lib/first-touch';

const store = (value: string | null) => {
  (globalThis as unknown as { sessionStorage: unknown }).sessionStorage = { getItem: () => value };
};

test('uses the visit source of this session, cleaned to the stored format', () => {
  store('News.YCombinator.com');
  assert.equal(currentFirstTouchSource(), 'news.ycombinator.com');
});

test('keeps the badge source', () => {
  store('badge');
  assert.equal(currentFirstTouchSource(), 'badge');
});

test('falls back to direct when nothing is known or storage fails', () => {
  store(null);
  assert.equal(currentFirstTouchSource(), 'direct');
  (globalThis as unknown as { sessionStorage: unknown }).sessionStorage = { getItem: () => { throw new Error('blocked'); } };
  assert.equal(currentFirstTouchSource(), 'direct');
});
