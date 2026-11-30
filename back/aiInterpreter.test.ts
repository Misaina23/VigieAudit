import assert from 'node:assert/strict';
import test from 'node:test';
import { buildComplianceNote } from './aiInterpreter.ts';
import { SAFETY_BOUNDARIES } from '../shared/safetyPolicy.ts';

test('final compliance note always states the prohibited activities', () => {
  const note = buildComplianceNote('Analyse limitée au périmètre convenu.', 'example.org', 0);

  assert.ok(note.startsWith('Analyse limitée au périmètre convenu.'));
  assert.ok(note.includes(SAFETY_BOUNDARIES));
  assert.equal(note.match(/Limites impératives :/g)?.length, 1);
});

test('final compliance note adds the scope and omitted-findings context', () => {
  const note = buildComplianceNote('', 'example.org', 3);

  assert.ok(note.includes('Analyse limitée au périmètre autorisé (example.org).'));
  assert.ok(note.includes(SAFETY_BOUNDARIES));
  assert.ok(note.includes('3 constat(s) supplémentaire(s) n’ont pas été inclus'));
});
