import React from 'react';

const S = ({ children, size = 26, viewBox = '0 0 24 24', stroke = 'currentColor', fill = 'none', sw = 1.8 }) => (
  <svg width={size} height={size} viewBox={viewBox} fill={fill} stroke={stroke} strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    {children}
  </svg>
);

export const PlusIcon = (p) => (<S {...p}><path d="M12 5v14M5 12h14" /></S>);
export const ChipIcon = (p) => (
  <S {...p}>
    <rect x="7" y="7" width="10" height="10" rx="1.6" />
    <path d="M9 3v3M12 3v3M15 3v3M9 18v3M12 18v3M15 18v3M3 9h3M3 12h3M3 15h3M18 9h3M18 12h3M18 15h3" />
  </S>
);
export const BoltIcon = (p) => (<S {...p} fill="currentColor" stroke="none"><path d="M13 2 4.2 13.2h5.4L9.4 22l9-11.6h-5.6L13 2Z" /></S>);
export const FileIcon = (p) => (<S {...p}><path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z" /><path d="M14 3v5h5" /></S>);
export const FolderIcon = (p) => (<S {...p}><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7Z" /></S>);
export const CheckIcon = (p) => (<S {...p} strokeWidth={2.6}><path d="m4.5 12.5 5 5 10-11" /></S>);
export const CrossIcon = (p) => (<S {...p} strokeWidth={2.6}><path d="M6 6l12 12M18 6 6 18" /></S>);
export const GearIcon = (p) => (
  <S {...p}><circle cx="12" cy="12" r="3.2" /><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.87l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06A1.7 1.7 0 0 0 15 19.4a1.7 1.7 0 0 0-1 1.55V21a2 2 0 1 1-4 0v-.09A1.7 1.7 0 0 0 9 19.4a1.7 1.7 0 0 0-1.87.34l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.55-1H3a2 2 0 1 1 0-4h.09A1.7 1.7 0 0 0 4.6 9a1.7 1.7 0 0 0-.34-1.87l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.7 1.7 0 0 0 9 4.6a1.7 1.7 0 0 0 1-1.55V3a2 2 0 1 1 4 0v.09A1.7 1.7 0 0 0 15 4.6a1.7 1.7 0 0 0 1.87-.34l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.7 1.7 0 0 0 19.4 9c.1.47.4.87.81 1.13.32.2.68.31 1.05.31H21a2 2 0 1 1 0 4h-.09a1.7 1.7 0 0 0-1.51.56Z" /></S>
);
export const HelpIcon = (p) => (<S {...p}><circle cx="12" cy="12" r="9" /><path d="M9.6 9a2.5 2.5 0 1 1 3.6 2.3c-.8.4-1.2 1-1.2 2.2M12 17.2v.1" /></S>);
export const ShieldIcon = (p) => (<S {...p}><path d="M12 3 5 6v5c0 4.4 3 8.4 7 9.8 4-1.4 7-5.4 7-9.8V6l-7-3Z" /><path d="m8.8 12.2 2.2 2.2 4.2-4.4" /></S>);
