import { act, renderHook } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { useShortcuts } from './useShortcuts'

describe('global keyboard shortcuts', () => {
  it('opens the command palette and shortcut sheet and closes on Escape', () => {
    const { result } = renderHook(() => useShortcuts())
    act(() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'k', metaKey: true })))
    expect(result.current.paletteOpen).toBe(true)
    act(() => window.dispatchEvent(new KeyboardEvent('keydown', { key: '?' })))
    expect(result.current.helpOpen).toBe(true)
    act(() => window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })))
    expect(result.current.paletteOpen).toBe(false)
    expect(result.current.helpOpen).toBe(false)
  })
})
