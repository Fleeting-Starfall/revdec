import React from 'react';
import { Header, Brand, BrandName, VersionBadge, HeaderRight, ConnDot } from '../styles';
import { GearIcon, HelpIcon } from './icons';

const Mark = () => (
  <svg width="42" height="42" viewBox="0 0 44 44" fill="none" aria-hidden="true">
    <rect x="1" y="1" width="42" height="42" rx="12" fill="url(#rg)" />
    <rect x="1" y="1" width="42" height="42" rx="12" stroke="rgba(255,255,255,.18)" />
    <path d="M15 31V13h8.1c4 0 6.6 2.3 6.6 5.9 0 2.7-1.4 4.6-3.7 5.4L31 31h-4.8l-4.2-5.9h-3V31H15Zm4.1-9.4h3.7c2 0 3.2-1.1 3.2-2.8 0-1.8-1.2-2.8-3.2-2.8h-3.7v5.6Z" fill="#04120f" />
    <circle cx="33" cy="33" r="4" fill="#f8fffe" stroke="#04120f" strokeWidth="2" />
    <defs>
      <linearGradient id="rg" x1="4" y1="4" x2="40" y2="40" gradientUnits="userSpaceOnUse">
        <stop stopColor="#5ff5df" /><stop offset="1" stopColor="#00aeef" />
      </linearGradient>
    </defs>
  </svg>
);

export default function BrandHeader({ connected, version }) {
  return (
    <Header>
      <Brand>
        <Mark />
        <div>
          <BrandName>revdec <VersionBadge>v{version || '1.5'}</VersionBadge></BrandName>
          <div style={{ fontSize: 12, color: '#a7acb3', marginTop: 2 }}>
            工业级逆向 / 强制解码工具 · 本地运行，样本不离开本机
          </div>
        </div>
      </Brand>
      <HeaderRight>
        <span title="本地后端连接状态">
          <ConnDot $ok={connected} />
          {connected ? '本地后端已连接' : '后端未连接'}
        </span>
        <span style={{ opacity: 0.65 }}><GearIcon size={19} /></span>
        <span style={{ opacity: 0.65 }}><HelpIcon size={19} /></span>
      </HeaderRight>
    </Header>
  );
}
