// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'

import { DecisionActionOrchestration, type DecisionAction } from './DecisionActionOrchestration'

const action: DecisionAction = {
  actionId: 'action-1',
  decisionId: 'decision-1',
  nodeId: 'node-1',
  title: 'Verify exposed service remediation',
  owner: 'Security operator',
  requestedBy: 'Security manager',
  slaHours: 24,
  state: 'pending',
  riskBefore: 8,
  confidenceBefore: 90,
  priority: 1,
  recommendedAction: 'Remove the exposed service and verify the result',
  remediationPlan: [],
  createdAt: '2026-01-01T00:00:00Z',
  updatedAt: '2026-01-01T00:00:00Z',
  events: [],
}

afterEach(() => cleanup())

describe('DecisionActionOrchestration', () => {
  it('renders structured API remediation steps and legacy string steps as text', () => {
    render(<DecisionActionOrchestration
      action={{ ...action, remediationPlan: [{ step: 'Review service necessity' }, 'Disable the unused service'] }}
      canAct={false}
    />)

    expect(screen.getByText('Review service necessity')).toBeTruthy()
    expect(screen.getByText('Disable the unused service')).toBeTruthy()
    expect(screen.queryByText('[object Object]')).toBeNull()
  })
})
