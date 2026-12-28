import React from 'react'
import { useOrg } from '../context/OrgContext'
import type { Organization } from '../api/types'

const colors = ['#3e68eb', '#7a53d3', '#00897f', '#bc5940', '#3779a5']

export function OrgMark({ org, small = false }: { org: Organization; small?: boolean }) {
  const { orgs } = useOrg()
  const index = Math.max(0, orgs.findIndex((item) => item.id === org.id))
  return (
    <span
      aria-hidden="true"
      className={`org-mark ${small ? 'w-8 h-8 rounded-[10px] text-sm' : 'w-11 h-11 rounded-[13px] text-lg'}`}
      style={{ backgroundColor: colors[index % colors.length] }}
    >
      {Array.from(org.name)[0]?.toUpperCase()}
    </span>
  )
}
