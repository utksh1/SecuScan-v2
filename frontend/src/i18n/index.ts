import { useEffect, useState } from 'react'

export type Locale = 'en' | 'es'
const STORAGE_KEY = 'secuscan-locale'

const messages: Record<Locale, Record<string, string>> = {
  en: {
    'nav.dashboard': 'Dashboard', 'nav.scanners': 'Scanners', 'nav.newTask': 'New Task',
    'nav.tasks': 'Tasks', 'nav.findings': 'Findings', 'nav.sniper': 'Sniper',
    'nav.targets': 'Targets', 'nav.surface': 'Attack Surface', 'nav.handlers': 'OOB Handlers',
    'nav.reports': 'Reports', 'nav.schedules': 'Schedules', 'nav.workflows': 'Workflows',
    'nav.vpn': 'VPN', 'nav.settings': 'Settings', 'nav.apiSpec': 'API Spec',
    'common.personal': 'Personal', 'common.authorizedOnly': 'Authorized use only',
    'shortcuts.title': 'Keyboard shortcuts', 'shortcuts.palette': 'Open page command palette',
    'shortcuts.help': 'Show this shortcut list', 'shortcuts.close': 'Close dialog',
  },
  es: {
    'nav.dashboard': 'Panel', 'nav.scanners': 'Escáneres', 'nav.newTask': 'Nueva tarea',
    'nav.tasks': 'Tareas', 'nav.findings': 'Hallazgos', 'nav.sniper': 'Sniper',
    'nav.targets': 'Objetivos', 'nav.surface': 'Superficie de ataque', 'nav.handlers': 'Gestores OOB',
    'nav.reports': 'Informes', 'nav.schedules': 'Programaciones', 'nav.workflows': 'Flujos de trabajo',
    'nav.vpn': 'VPN', 'nav.settings': 'Configuración', 'nav.apiSpec': 'Especificación API',
    'common.personal': 'Personal', 'common.authorizedOnly': 'Solo uso autorizado',
    'shortcuts.title': 'Atajos de teclado', 'shortcuts.palette': 'Abrir paleta de páginas',
    'shortcuts.help': 'Mostrar esta lista de atajos', 'shortcuts.close': 'Cerrar diálogo',
  },
}

export function missingTranslationKeys(locale: Locale): string[] {
  return Object.keys(messages.en).filter((key) => !messages[locale][key]?.trim())
}

export function translate(key: string, locale: Locale = getLocale()): string {
  return messages[locale][key] ?? messages.en[key] ?? key
}

export function getLocale(): Locale {
  if (typeof localStorage === 'undefined') return 'en'
  return localStorage.getItem(STORAGE_KEY) === 'es' ? 'es' : 'en'
}

export function setLocale(locale: Locale) {
  localStorage.setItem(STORAGE_KEY, locale)
  window.dispatchEvent(new Event('secuscan:locale-changed'))
}

export function useI18n() {
  const [locale, updateLocale] = useState<Locale>(getLocale)
  useEffect(() => {
    const sync = () => updateLocale(getLocale())
    window.addEventListener('secuscan:locale-changed', sync)
    return () => window.removeEventListener('secuscan:locale-changed', sync)
  }, [])
  return {
    locale,
    setLocale,
    t: (key: string) => translate(key, locale),
  }
}
