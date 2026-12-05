import styled, { keyframes, css } from 'styled-components';
import { colors, font, radius, shadow, button } from './theme';

export const GlobalStyle = styled.div`
  min-height: 100vh;
  background: radial-gradient(1200px 700px at 15% -10%, #4f545c 0%, ${colors.background} 55%, ${colors.backgroundDeep} 100%);
  color: ${colors.text};
  font-family: ${font.family};
  font-size: ${font.size}px;
  display: flex;
  flex-direction: column;
`;

export const Shell = styled.div`
  width: min(1120px, calc(100vw - 48px));
  margin: 0 auto;
  flex: 1;
  display: flex;
  flex-direction: column;
`;

export const Header = styled.header`
  height: 76px;
  display: flex;
  align-items: center;
  justify-content: space-between;
`;

export const Brand = styled.div`
  display: flex;
  align-items: center;
  gap: 12px;
`;

export const BrandName = styled.div`
  font-size: 20px;
  font-weight: 700;
  letter-spacing: 0.3px;
`;

export const VersionBadge = styled.span`
  margin-left: 8px;
  padding: 2px 8px;
  border-radius: 10px;
  background: ${colors.primarySoft};
  color: ${colors.primary};
  font-size: 12px;
  font-weight: 600;
  vertical-align: middle;
`;

export const HeaderRight = styled.div`
  display: flex;
  align-items: center;
  gap: 16px;
  color: ${colors.textMuted};
  font-size: 13px;
`;

export const ConnDot = styled.span`
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
  margin-right: 7px;
  background: ${(p) => (p.$ok ? colors.success : colors.danger)};
  box-shadow: 0 0 0 4px ${(p) => (p.$ok ? 'rgba(95,184,53,.15)' : 'rgba(217,83,79,.15)')};
`;

export const Card = styled.section`
  background: ${colors.panel};
  border: 1px solid ${colors.border};
  border-radius: ${radius.card}px;
  box-shadow: ${shadow.card};
  padding: 34px 38px 30px;
  margin-bottom: 26px;
`;

export const Footer = styled.footer`
  padding: 18px 0 26px;
  color: ${colors.textMuted};
  font-size: 12px;
  text-align: center;
`;

export const StepGrid = styled.div`
  display: grid;
  grid-template-columns: 1fr 1fr 1fr;
  gap: 30px;
  align-items: start;
  @media (max-width: 900px) { grid-template-columns: 1fr; }
`;

export const StepCol = styled.div`
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  text-align: center;
  min-height: 196px;
  ${(p) => p.$dim && css`opacity: 0.42; filter: saturate(0.6);`}
`;

export const StepIcon = styled.div`
  width: 64px;
  height: 64px;
  border-radius: 50%;
  display: flex;
  align-items: center;
  justify-content: center;
  background: ${(p) => (p.$active ? 'rgba(255,255,255,0.93)' : 'rgba(255,255,255,0.07)')};
  color: ${(p) => (p.$active ? '#2b2e33' : colors.textMuted)};
  border: 1px solid ${(p) => (p.$active ? 'transparent' : colors.border)};
  transition: all 0.25s ease;
  box-shadow: ${(p) => (p.$active ? '0 10px 24px rgba(0,0,0,.35)' : 'none')};
  ${(p) => p.$done && css`background: ${colors.primary}; color: #fff; border-color: transparent;`}
`;

export const StepTitle = styled.div`margin-top: 18px; font-size: 17px; font-weight: 600;`;
export const StepHint = styled.div`margin-top: 6px; font-size: 13px; line-height: 1.5; color: ${colors.textMuted}; min-height: 38px;`;

export const DashLine = styled.div`
  position: absolute;
  top: 32px;
  left: calc(50% + 52px);
  width: calc(100% - 44px);
  border-top: 2px dashed ${colors.borderStrong};
  pointer-events: none;
  @media (max-width: 900px) { display: none; }
`;

export const PrimaryButton = styled.button`
  width: ${button.width}px;
  max-width: 100%;
  height: ${button.height}px;
  border: 0;
  border-radius: ${radius.button}px;
  font-size: 16px;
  font-weight: 600;
  font-family: inherit;
  cursor: pointer;
  color: #fff;
  background: linear-gradient(180deg, ${colors.primary} 0%, ${colors.primaryDark} 100%);
  box-shadow: ${shadow.button};
  transition: transform .14s ease, box-shadow .14s ease, filter .14s ease;
  &:hover { transform: translateY(-1px); filter: brightness(1.06); }
  &:active { transform: translateY(0); }
  &:disabled { cursor: not-allowed; background: ${colors.disabledBg}; color: ${colors.disabledFg}; box-shadow: none; transform: none; }
`;

export const GhostButton = styled.button`
  width: ${button.width}px;
  max-width: 100%;
  height: ${button.height}px;
  border: 0;
  border-radius: ${radius.button}px;
  font-size: 16px;
  font-weight: 500;
  font-family: inherit;
  cursor: pointer;
  color: #fff;
  background: ${colors.panelSoft};
  transition: background .14s ease;
  &:hover { background: ${colors.panelRaised}; }
  &:disabled { cursor: not-allowed; color: ${colors.disabledFg}; }
`;

export const LinkButton = styled.button`
  border: 0;
  background: transparent;
  color: ${colors.primary};
  font-size: 14px;
  font-family: inherit;
  cursor: pointer;
  padding: 6px 2px;
  &:hover { text-decoration: underline; }
`;

export const DropZone = styled.div`
  width: 100%;
  border: 2px dashed ${(p) => (p.$hot ? colors.primary : colors.borderStrong)};
  border-radius: ${radius.card}px;
  background: ${(p) => (p.$hot ? colors.primarySoft : 'rgba(0,0,0,0.10)')};
  padding: 26px 18px;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 8px;
  transition: all .18s ease;
  cursor: pointer;
  color: ${colors.textMuted};
`;

export const DropName = styled.div`font-size: 15px; font-weight: 600; color: ${colors.text}; margin-top: 4px;`;
export const DropMeta = styled.div`font-size: 12px; color: ${colors.textMuted}; word-break: break-all;`;

export const Preset = styled.button`
  width: 100%;
  text-align: left;
  padding: 12px 14px;
  margin-bottom: 10px;
  border-radius: ${radius.small}px;
  border: 1.5px solid ${(p) => (p.$on ? colors.primary : colors.border)};
  background: ${(p) => (p.$on ? colors.primarySoft : 'rgba(0,0,0,0.12)')};
  color: ${colors.text};
  font-family: inherit;
  font-size: 14px;
  cursor: pointer;
  display: flex;
  align-items: center;
  justify-content: space-between;
  transition: all .15s ease;
  &:hover { border-color: ${colors.primary}; }
`;

export const PresetName = styled.span`
  font-weight: 600;
  ${(p) => p.$on && css`color: ${colors.primary};`}
`;
export const PresetHint = styled.div`font-size: 12px; color: ${colors.textMuted}; margin-top: 3px;`;

export const SwitchRow = styled.label`
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 8px 2px;
  font-size: 14px;
  color: ${colors.textSoft};
  cursor: pointer;
`;

export const Switch = styled.span`
  width: 40px;
  height: 22px;
  border-radius: 12px;
  background: ${(p) => (p.$on ? colors.primary : '#3a3d43')};
  position: relative;
  transition: background .18s ease;
  flex: none;
  &:after {
    content: '';
    position: absolute;
    top: 3px;
    left: ${(p) => (p.$on ? '21px' : '3px')};
    width: 16px;
    height: 16px;
    border-radius: 50%;
    background: #fff;
    transition: left .18s ease;
  }
`;

const progressPulse = keyframes`
  0% { background-position: 0% 50%; }
  100% { background-position: 200% 50%; }
`;

export const BarTrack = styled.div`width: 100%; height: 10px; border-radius: 6px; background: #34373d; overflow: hidden; margin: 14px 0 8px;`;

export const BarFill = styled.div`
  height: 100%;
  width: ${(p) => `${Math.max(2, Math.min(100, p.$pct))}%`};
  border-radius: 6px;
  background: linear-gradient(90deg, ${colors.primaryDark}, ${colors.primary}, #66d9ff, ${colors.primary});
  background-size: 200% 100%;
  animation: ${progressPulse} 2.2s linear infinite;
  transition: width .4s ease;
`;

export const StageLine = styled.div`display: flex; justify-content: space-between; font-size: 13px; color: ${colors.textMuted};`;

export const LogPanel = styled.pre`
  margin: 14px 0 0;
  max-height: 170px;
  overflow: auto;
  background: #2e3136;
  border: 1px solid ${colors.border};
  border-radius: ${radius.small}px;
  padding: 12px 14px;
  font-family: ${font.mono};
  font-size: 11.5px;
  line-height: 1.55;
  color: #c8cdd3;
  white-space: pre-wrap;
  word-break: break-all;
`;

const pop = keyframes`
  0% { transform: scale(.6); opacity: 0; }
  70% { transform: scale(1.06); }
  100% { transform: scale(1); opacity: 1; }
`;

export const BigMark = styled.div`
  width: 86px;
  height: 86px;
  border-radius: 50%;
  margin: 6px auto 8px;
  display: flex;
  align-items: center;
  justify-content: center;
  background: ${(p) => (p.$ok ? 'rgba(95,184,53,.15)' : 'rgba(217,83,79,.15)')};
  border: 2px solid ${(p) => (p.$ok ? colors.success : colors.danger)};
  color: ${(p) => (p.$ok ? colors.success : colors.danger)};
  animation: ${pop} .45s ease both;
`;

export const ResultTitle = styled.div`text-align: center; font-size: 24px; font-weight: 700; margin-bottom: 4px;`;
export const ResultSub = styled.div`text-align: center; color: ${colors.textMuted}; font-size: 13px; margin-bottom: 22px;`;

export const StatGrid = styled.div`
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 12px;
  margin-bottom: 22px;
  @media (max-width: 900px) { grid-template-columns: repeat(2, 1fr); }
`;

export const Stat = styled.div`background: rgba(0,0,0,0.16); border: 1px solid ${colors.border}; border-radius: ${radius.small}px; padding: 12px 14px;`;
export const StatLabel = styled.div`font-size: 12px; color: ${colors.textMuted}; margin-bottom: 4px;`;
export const StatValue = styled.div`font-size: 19px; font-weight: 650; color: ${colors.text}; word-break: break-all;`;
export const ButtonRow = styled.div`display: flex; gap: 12px; justify-content: center; flex-wrap: wrap;`;

export const Toast = styled.div`
  position: fixed;
  left: 50%;
  bottom: 34px;
  transform: translateX(-50%);
  background: ${(p) => (p.$level === 'error' ? colors.danger : colors.panelRaised)};
  color: #fff;
  padding: 11px 18px;
  border-radius: 8px;
  font-size: 13px;
  box-shadow: 0 10px 30px rgba(0,0,0,.4);
  z-index: 50;
  max-width: min(720px, calc(100vw - 40px));
`;
