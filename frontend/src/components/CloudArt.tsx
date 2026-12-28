import React from 'react'
import { ShieldCheck, UsersRound, Check } from 'lucide-react'

// A small inline illustration. All gradients, shadows and symbols are local.
export function CloudArt() {
  const tile =
    'M135 215 Q123 208 135 201 L244 145 Q260 137 276 145 L385 201 Q397 208 385 215 L276 272 Q260 280 244 272Z'
  const cloud =
    'M194 167 C170 167 155 151 155 129 C155 107 171 91 192 90 C195 55 222 34 253 34 C282 34 305 52 313 80 C339 78 361 96 361 123 C361 147 343 167 317 167Z'
  return (
    <svg
      className="cloud-art text-blue-300"
      aria-hidden="true"
      viewBox="0 0 520 340"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
    >
      <defs>
        <linearGradient id="side">
          <stop stopColor="#60a5fa" />
          <stop offset=".43" stopColor="#3b82f6" />
          <stop offset=".50" stopColor="#60a5fa" />
          <stop offset=".57" stopColor="#2563eb" />
          <stop offset="1" stopColor="#1e40af" />
        </linearGradient>
        <linearGradient id="plate" x2=".85" y2=".98">
          <stop stopColor="#bfdbfe" />
          <stop offset=".56" stopColor="#60a5fa" />
          <stop offset="1" stopColor="#2563eb" />
        </linearGradient>
        <linearGradient id="ice" x2=".72" y2="1">
          <stop stopColor="#fff" />
          <stop offset=".52" stopColor="#eff6ff" />
          <stop offset="1" stopColor="#bfdbfe" />
        </linearGradient>
        <linearGradient id="edge" x2=".95" y2=".3">
          <stop stopColor="#eff6ff" />
          <stop offset=".45" stopColor="#93c5fd" />
          <stop offset="1" stopColor="#60a5fa" />
        </linearGradient>
        <radialGradient id="cloud" cx=".28" cy=".1" r=".97">
          <stop stopColor="#ffffff" />
          <stop offset=".52" stopColor="#f8fbff" />
          <stop offset=".83" stopColor="#e0efff" />
          <stop offset="1" stopColor="#bfdbfe" />
        </radialGradient>
        <radialGradient id="gem" cx=".3" cy=".15" r=".82">
          <stop stopColor="#dbeafe" />
          <stop offset=".5" stopColor="#60a5fa" />
          <stop offset="1" stopColor="#2563eb" />
        </radialGradient>
        <filter id="mist" x="-70%" y="-150%" width="240%" height="420%">
          <feGaussianBlur stdDeviation="13" />
        </filter>
        <filter id="lift" x="-60%" y="-60%" width="240%" height="240%">
          <feDropShadow dx="0" dy="9" stdDeviation="7" floodColor="#1e40af" floodOpacity=".16" />
        </filter>
      </defs>
      <g stroke="currentColor" opacity=".35">
        <ellipse cx="260" cy="203" rx="224" ry="90" strokeDasharray="4 7" transform="rotate(-10 260 203)" />
        <ellipse cx="260" cy="211" rx="201" ry="86" strokeDasharray="4 7" transform="rotate(10 260 211)" />
        <path d="M55 110L260 218L458 115M62 302L260 208L440 305" strokeDasharray="3 6" />
      </g>
      <ellipse cx="259" cy="264" rx="110" ry="39" fill="#1d4ed8" opacity=".18" filter="url(#mist)" />
      <g transform="translate(0 24)">
        <path
          d="M129 208L391 208V224Q391 228 385 231L276 288Q260 296 244 288L135 231Q129 228 129 224Z"
          fill="url(#side)"
        />
        <path d={tile} fill="url(#plate)" stroke="#93c5fd" strokeWidth="1.5" />
        <path d="M146 227L245 279Q260 286 275 279L374 227" stroke="white" strokeOpacity=".27" />
        <circle cx="170" cy="241" r="2.6" fill="#bae6fd" />
        <circle cx="179" cy="246" r="2.6" fill="#e0f2fe" />
      </g>
      <g transform="translate(0 -7)" filter="url(#lift)">
        <path
          d="M129 208L391 208V222Q391 226 385 229L276 286Q260 294 244 286L135 229Q129 226 129 222Z"
          fill="url(#edge)"
        />
        <path d={tile} fill="url(#ice)" stroke="#fff" strokeWidth="1.5" />
        <path d={tile} transform="translate(52 42) scale(.8)" stroke="#fff" strokeWidth="2" />
      </g>
      <ellipse cx="263" cy="199" rx="81" ry="12" fill="#2563eb" opacity=".28" filter="url(#mist)" />
      <g transform="translate(0 7) rotate(-7 253 124)" filter="url(#lift)">
        <path d={cloud} transform="translate(10 13)" fill="url(#edge)" />
        <path d={cloud} transform="translate(5 8)" fill="url(#edge)" />
        <path d={cloud} fill="url(#cloud)" stroke="#fff" strokeWidth="1.8" />
        <path
          d="M196 91C204 48 248 22 290 53"
          stroke="white"
          strokeWidth="4"
          strokeLinecap="round"
          opacity=".74"
        />
        <path
          d="M235 115L257 93L279 115M257 95V143"
          stroke="#93c5fd"
          strokeLinecap="round"
          strokeLinejoin="round"
          strokeWidth="13"
        />
        <path
          d="M235 113L257 91L279 113M257 93V141"
          stroke="url(#plate)"
          strokeLinecap="round"
          strokeLinejoin="round"
          strokeWidth="11"
        />
      </g>
      <g filter="url(#lift)" transform="translate(76 111) rotate(-13)">
        <rect width="56" height="56" rx="16" fill="url(#ice)" stroke="white" strokeWidth="1.5" />
        <UsersRound x={13} y={13} size={30} color="#2563eb" strokeWidth={1.9} />
      </g>
      <g filter="url(#lift)" transform="translate(390 66) rotate(14)">
        <rect width="62" height="62" rx="19" fill="url(#plate)" stroke="#dbeafe" strokeWidth="1.4" />
        <ShieldCheck x={14} y={14} size={34} color="#fff" strokeWidth={2} />
      </g>
      <g filter="url(#lift)" transform="translate(411 215)">
        <circle r="18" fill="#10b981" stroke="#d1fae5" strokeWidth="2" />
        <Check x={-11} y={-11} size={22} color="white" strokeWidth={3} />
      </g>
      <circle cx="106" cy="245" r="9" fill="url(#gem)" />
      <circle cx="329" cy="24" r="5" fill="url(#gem)" />
      <g fill="currentColor">
        <path id="star" d="M0 -11 Q1 0 10 0Q1 1 0 11 Q-1 1 -10 0 Q-1 0 0 -11Z" transform="translate(146 66)" />
        <path d="M0 -11 Q1 0 10 0Q1 1 0 11 Q-1 1 -10 0 Q-1 0 0 -11Z" transform="translate(371 289) scale(.86)" />
      </g>
    </svg>
  )
}
