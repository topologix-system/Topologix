import { render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { useNodes } from '../hooks'
import { useSnapshotStore, useUIStore } from '../store'
import type { NodeProperties } from '../types'
import { NodeSelector } from './NodeSelector'

vi.mock('react-i18next', () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}))

vi.mock('../hooks', () => ({ useNodes: vi.fn() }))

const makeNode = (node: string) => ({ node }) as NodeProperties

const mockNodes = (nodes: NodeProperties[] | undefined) => {
  vi.mocked(useNodes).mockReturnValue({ data: nodes, isLoading: false, isError: false } as ReturnType<typeof useNodes>)
}

const optionLabels = () =>
  within(screen.getByRole('combobox', { name: 'nodeSelector.label' }))
    .getAllByRole('option')
    .slice(1)
    .map((option) => option.textContent)

describe('NodeSelector', () => {
  beforeEach(() => {
    useSnapshotStore.setState({ currentSnapshotName: 'snap-a' })
    useUIStore.setState({ selectedNodeId: null })
  })

  afterEach(() => vi.clearAllMocks())

  it('lists nodes by name with digits compared as numbers and without regard to case', () => {
    mockNodes(['sw10', 'Core-1', 'sw2', 'core-10', 'SW1', 'core-2', 'edge'].map(makeNode))
    render(<NodeSelector />)

    expect(optionLabels()).toEqual(['Core-1', 'core-2', 'core-10', 'edge', 'SW1', 'sw2', 'sw10'])
  })

  it('does not reorder the node data it receives', () => {
    const nodes = ['sw10', 'sw2', 'sw1'].map(makeNode)
    mockNodes(nodes)
    render(<NodeSelector />)

    expect(optionLabels()).toEqual(['sw1', 'sw2', 'sw10'])
    expect(nodes.map((node) => node.node)).toEqual(['sw10', 'sw2', 'sw1'])
  })

  it('lists no nodes when no snapshot is active', () => {
    useSnapshotStore.setState({ currentSnapshotName: null })
    mockNodes(['sw2', 'sw1'].map(makeNode))
    render(<NodeSelector />)

    expect(optionLabels()).toEqual([])
    expect(screen.getByRole('option', { name: 'nodeSelector.noActiveSnapshot' })).toBeInTheDocument()
  })

  it('lists no nodes while node data is not loaded', () => {
    mockNodes(undefined)
    render(<NodeSelector />)

    expect(optionLabels()).toEqual([])
  })
})
