import { beforeEach, describe, expect, it } from 'vitest'
import { getLocale, setLocale } from './index'

describe('locale preference', () => {
  beforeEach(() => localStorage.clear())

  it('defaults to English and persists the selected language', () => {
    expect(getLocale()).toBe('en')
    setLocale('es')
    expect(getLocale()).toBe('es')
    expect(localStorage.getItem('secuscan-locale')).toBe('es')
  })
})
