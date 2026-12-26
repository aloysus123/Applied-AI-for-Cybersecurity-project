import { type CSSProperties, type ReactNode, useEffect, useRef, useState } from "react"

interface ScrollRevealProps {
  children: ReactNode
  delayMs?: number
  className?: string
}

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return true
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches
}

export function ScrollReveal({ children, delayMs = 0, className = "" }: ScrollRevealProps) {
  const ref = useRef<HTMLDivElement>(null)
  const [visible, setVisible] = useState(
    () => typeof IntersectionObserver === "undefined" || prefersReducedMotion()
  )

  useEffect(() => {
    if (visible) return
    const node = ref.current
    if (!node) return

    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setVisible(true)
          observer.disconnect()
        }
      },
      { threshold: 0.08, rootMargin: "0px 0px -16px 0px" }
    )
    observer.observe(node)
    return () => observer.disconnect()
  }, [visible])

  const style = delayMs > 0 ? ({ "--reveal-delay": `${delayMs}ms` } as CSSProperties) : undefined

  return (
    <div
      ref={ref}
      style={style}
      className={`reveal-item ${visible ? "reveal-visible" : ""} ${className}`.trim()}
    >
      {children}
    </div>
  )
}
