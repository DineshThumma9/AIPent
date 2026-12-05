import { useEffect, useState } from 'react'
import { flushSync } from 'react-dom'
import App from './App'
import LandingPage from './LandingPage'

const isLandingPath = (path: string) => /^\/landing\/?$/.test(path)

function routeUpdate(update: () => void) {
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  const doc = document as Document & {
    startViewTransition?: (callback: () => void) => unknown
  }

  if (reduce || !doc.startViewTransition) update()
  else doc.startViewTransition(update)
}

export default function Root() {
  const [path, setPath] = useState(() => window.location.pathname)

  useEffect(() => {
    const onPop = () =>
      routeUpdate(() => flushSync(() => setPath(window.location.pathname)))
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  // Both surfaces live in one document. Intercept the two route links so the
  // landing-to-desk switch can cross-fade instead of reloading to a white page.
  useEffect(() => {
    const onClick = (event: MouseEvent) => {
      if (event.defaultPrevented || event.button !== 0) return
      if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
        return
      }

      const anchor = (event.target as Element | null)?.closest('a')
      if (
        !anchor ||
        anchor.target === '_blank' ||
        anchor.hasAttribute('download')
      ) {
        return
      }

      const href = anchor.getAttribute('href')
      if (!href || href.startsWith('#')) return

      const url = new URL(href, window.location.href)
      if (url.origin !== window.location.origin) return
      if (url.pathname !== '/' && !isLandingPath(url.pathname)) return

      event.preventDefault()

      const reduce = window.matchMedia(
        '(prefers-reduced-motion: reduce)',
      ).matches

      if (url.pathname === window.location.pathname) {
        window.scrollTo({ top: 0, behavior: reduce ? 'auto' : 'smooth' })
        return
      }

      routeUpdate(() => {
        window.history.pushState({}, '', url.pathname)
        flushSync(() => setPath(url.pathname))
        window.scrollTo(0, 0)
      })
    }

    document.addEventListener('click', onClick)
    return () => document.removeEventListener('click', onClick)
  }, [])

  return (
    <div className="route-root" key={path}>
      {isLandingPath(path) ? <LandingPage /> : <App />}
    </div>
  )
}
