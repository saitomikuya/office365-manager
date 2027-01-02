import type { Organization } from '../api/types'

const colors = ['#3e68eb', '#7a53d3', '#00897f', '#bc5940', '#3779a5']

export function OrgMark({ org, small = false }: { org: Organization; small?: boolean }) {
  const index = Array.from(org.id).reduce((n, c) => (n * 31 + c.charCodeAt(0)) % colors.length, 0)
  return (
    <span
      aria-hidden="true"
      className={`org-mark ${small ? 'w-8 h-8 rounded-[10px] text-sm' : 'w-11 h-11 rounded-[13px] text-lg'}`}
      style={{ backgroundColor: colors[index % colors.length] }}
    >
      {Array.from(org.name.replace(/^\d+\s*[·.、_-]\s*/, '') || org.name)[0]?.toUpperCase()}
    </span>
  )
}
