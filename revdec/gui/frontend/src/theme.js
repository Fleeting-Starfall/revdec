// 设计语言提取自 balenaEtcher（Apache-2.0）lib/gui/app/theme.ts：
// 背景 #4d5057、主色 #00aeef、柔和 #64686a、禁用 #3a3c41、成功 #5fb835、
// 危险 #d9534f、警告 #fca321；按钮 200×48、圆角 24、基础字号 16。
// 本项目按该体系为 revdec 定制（深色、青色强调），不含 Etcher 素材。
export const colors = {
  background: '#40434a',
  backgroundDeep: '#363940',
  panel: '#4d5057',
  panelSoft: '#555960',
  panelRaised: '#5b6068',
  border: 'rgba(255,255,255,0.09)',
  borderStrong: 'rgba(255,255,255,0.18)',
  text: '#ffffff',
  textSoft: '#d6d9dd',
  textMuted: '#a7acb3',
  disabledBg: '#3a3c41',
  disabledFg: '#787c7f',
  primary: '#00aeef',
  primaryDark: '#0093c9',
  primarySoft: 'rgba(0,174,239,0.14)',
  success: '#5fb835',
  danger: '#d9534f',
  warning: '#fca321',
};

export const font = {
  family:
    '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Source Sans Pro", sans-serif',
  mono: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
  size: 16,
};

export const radius = { button: 24, card: 10, small: 8 };
export const button = { width: 200, height: 48 };
export const shadow = {
  card: '0 20px 60px rgba(0,0,0,0.35), 0 2px 8px rgba(0,0,0,0.18)',
  button: '0 6px 18px rgba(0,174,239,0.28)',
};
