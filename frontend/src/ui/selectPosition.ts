type Anchor = Pick<DOMRect, 'top' | 'bottom' | 'left' | 'width'>
type Viewport = Pick<VisualViewport, 'offsetLeft' | 'offsetTop' | 'width' | 'height'>

// Fixed coordinates use the layout viewport. The area above a soft keyboard
// can be smaller and offset, even when window.innerHeight is unchanged.
export function positionSelect(
  anchor: Anchor,
  viewport: Viewport,
  content: { width: number; height: number },
  searchable: boolean,
) {
  const margin = 8
  const gap = 6
  const x = viewport.offsetLeft + margin
  const y = viewport.offsetTop + margin
  const width = Math.max(0, viewport.width - 2 * margin)
  const height = Math.max(0, viewport.height - 2 * margin)
  const minWidth = Math.min(width, Math.max(anchor.width, searchable ? 255 : 130))
  const maxWidth = Math.min(width, Math.max(minWidth, 360))
  const usedWidth = Math.min(maxWidth, Math.max(minWidth, content.width))
  const left = Math.max(x, Math.min(anchor.left, x + width - usedWidth))
  const above = anchor.top - gap - y
  const below = y + height - anchor.bottom - gap
  const flip = below < Math.min(content.height, 280) && above > below
  // Allow overlap if the trigger has scrolled out of view or the keyboard
  // leaves too little space for a search field and one result on either side.
  const maxHeight = Math.min(280, height, Math.max(120, flip ? above : below))
  const usedHeight = Math.min(content.height, maxHeight)
  const preferred = flip ? anchor.top - gap - usedHeight : anchor.bottom + gap
  const top = Math.max(y, Math.min(preferred, y + height - usedHeight))
  return { top, left, minWidth, maxWidth, maxHeight }
}
