import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import {
  MAX_VISIBLE_SECURITY_ALERTS,
  dismissSecurityAlert,
  normalizeSecurityAlert,
  pushSecurityAlert,
  resolveAlertTargetFragment,
  shouldConnectAdminWebSocket,
} from './securityAlertLogic.ts'

describe('securityAlertLogic', () => {
  it('gates WebSocket connection strictly on unlocked auth state', () => {
    assert.equal(shouldConnectAdminWebSocket(true), false)
    assert.equal(shouldConnectAdminWebSocket(false), true)
  })

  it('rejects non-SECURITY_ALERT frames and invalid inputs', () => {
    assert.equal(normalizeSecurityAlert(null), null)
    assert.equal(normalizeSecurityAlert('SECURITY_ALERT'), null)
    assert.equal(normalizeSecurityAlert({ type: 'HITL_APPROVAL_REQUIRED' }), null)
  })

  it('normalizes metadata and strips non-allowlisted payload fields', () => {
    const raw = {
      type: 'SECURITY_ALERT',
      category: 'block',
      title: 'Policy Block',
      message: 'dlp blocked query_db',
      target_fragment: 'audit',
      event_id: 'evt-1',
      timestamp: '2026-12-24T12:00:00Z',
      tool_name: 'query_db',
      filter_name: 'dlp',
      decision: 'BLOCKED',
      raw_payload_preview: 'sk-secret-canary',
      arguments: { token: 'secret' },
      response: 'sensitive-data',
    }
    const alert = normalizeSecurityAlert(raw)
    assert.ok(alert)
    assert.equal(alert.event_id, 'evt-1')
    assert.equal(alert.target_fragment, 'audit')
    assert.equal(alert.tool_name, 'query_db')
    assert.equal(alert.filter_name, 'dlp')
    assert.equal(alert.decision, 'BLOCKED')
    assert.equal('raw_payload_preview' in alert, false)
    assert.equal('arguments' in alert, false)
    assert.equal('response' in alert, false)
  })

  it('allowlists target_fragment strictly to audit or guards', () => {
    assert.equal(resolveAlertTargetFragment('guards'), 'guards')
    assert.equal(resolveAlertTargetFragment(' GUARDS '), 'guards')
    assert.equal(resolveAlertTargetFragment('audit'), 'audit')
    assert.equal(resolveAlertTargetFragment('javascript:alert(1)'), 'audit')
    assert.equal(resolveAlertTargetFragment(undefined), 'audit')

    const guardAlert = normalizeSecurityAlert({
      type: 'SECURITY_ALERT',
      category: 'guard_offline',
      target_fragment: 'guards',
      event_id: 'guard-1',
    })
    assert.ok(guardAlert)
    assert.equal(guardAlert.target_fragment, 'guards')
    assert.equal(guardAlert.title, 'Semantic Guard Offline')
  })

  it('deduplicates by event_id and caps burst size to MAX_VISIBLE_SECURITY_ALERTS', () => {
    const makeAlert = (id: string) =>
      normalizeSecurityAlert({
        type: 'SECURITY_ALERT',
        category: 'block',
        event_id: id,
        timestamp: '2026-12-24T12:00:00Z',
      })!

    let state = [makeAlert('1'), makeAlert('2')]
    // Duplicate event_id moves to front without inflating count
    state = pushSecurityAlert(state, makeAlert('2'))
    assert.deepEqual(
      state.map((a) => a.event_id),
      ['2', '1']
    )

    // Burst beyond max visible is capped at 4
    state = pushSecurityAlert(state, makeAlert('3'))
    state = pushSecurityAlert(state, makeAlert('4'))
    state = pushSecurityAlert(state, makeAlert('5'))
    assert.equal(state.length, MAX_VISIBLE_SECURITY_ALERTS)
    assert.deepEqual(
      state.map((a) => a.event_id),
      ['5', '4', '3', '2']
    )

    // Dismiss removes target alert cleanly
    state = dismissSecurityAlert(state, '3')
    assert.deepEqual(
      state.map((a) => a.event_id),
      ['5', '4', '2']
    )
  })
})
