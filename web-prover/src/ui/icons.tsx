import type { ReactNode } from "react";

interface IconProps {
  size?: number;
  color?: string;
  stroke?: number;
  className?: string;
}

function Icon({ size = 18, color = "currentColor", stroke = 2, className, children, box }: IconProps & { children: ReactNode; box: number }) {
  return (
    <svg
      aria-hidden="true"
      focusable="false"
      width={size}
      height={size}
      viewBox={`0 0 ${box} ${box}`}
      fill="none"
      stroke={color}
      strokeWidth={stroke}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
    >
      {children}
    </svg>
  );
}

export const ShieldIcon = (p: IconProps) => (
  <Icon box={26} size={26} {...p}>
    <path d="M13 2.5l8.5 3.2v6.6c0 5-3.4 9.2-8.5 11.2-5.1-2-8.5-6.2-8.5-11.2V5.7z" />
    <path d="M9 13.2l2.8 2.8 5.2-5.6" />
  </Icon>
);
export const ArrowIcon = (p: IconProps) => (
  <Icon box={18} {...p}>
    <path d="M2 9h11" />
    <path d="M9.5 5l4 4-4 4" />
  </Icon>
);
export const LockIcon = (p: IconProps) => (
  <Icon box={18} {...p}>
    <rect x="3.5" y="8" width="11" height="7.5" rx="1.5" />
    <path d="M6 8V5.5a3 3 0 0 1 6 0V8" />
  </Icon>
);
export const ChevronIcon = (p: IconProps) => (
  <Icon box={18} {...p}>
    <path d="M7 4l5 5-5 5" />
  </Icon>
);
export const CheckCircleIcon = (p: IconProps) => (
  <Icon box={20} size={20} {...p}>
    <circle cx="10" cy="10" r="8" />
    <path d="M6.5 10.2l2.4 2.4 4.6-5" />
  </Icon>
);
export const CheckCircleLargeIcon = (p: IconProps) => (
  <Icon box={22} size={22} {...p}>
    <circle cx="11" cy="11" r="9" />
    <path d="M7 11.3l2.7 2.7 5.3-5.8" />
  </Icon>
);
export const CheckBigIcon = (p: IconProps) => (
  <Icon box={28} size={28} stroke={2.5} {...p}>
    <path d="M6 14.5l5.5 5.5L22 8.5" />
  </Icon>
);
export const WarnIcon = (p: IconProps) => (
  <Icon box={18} {...p}>
    <path d="M9 2.5l7 12.5H2z" />
    <path d="M9 7.5v3.5" />
    <path d="M9 13.2v.1" />
  </Icon>
);
export const StopIcon = (p: IconProps) => (
  <Icon box={18} {...p}>
    <path d="M6 2h6l4 4v6l-4 4H6l-4-4V6z" />
    <path d="M9 5.5v4" />
    <path d="M9 12.3v.1" />
  </Icon>
);
export const MonitorIcon = (p: IconProps) => (
  <Icon box={28} size={28} {...p}>
    <rect x="3" y="5" width="22" height="16" rx="2" />
    <path d="M3 10h22" />
    <path d="M10 25h8" />
  </Icon>
);
export const PhoneIcon = (p: IconProps) => (
  <Icon box={28} size={28} {...p}>
    <rect x="8" y="3" width="12" height="22" rx="2.5" />
    <path d="M12.5 21h3" />
  </Icon>
);
export const HardwareIcon = (p: IconProps) => (
  <Icon box={28} size={28} {...p}>
    <rect x="3" y="10" width="15" height="8" rx="2" />
    <path d="M18 14h7" />
    <circle cx="8" cy="14" r="1.5" />
  </Icon>
);
export const KeyIcon = (p: IconProps) => (
  <Icon box={28} size={28} {...p}>
    <circle cx="9" cy="14" r="5" />
    <path d="M14 14h11" />
    <path d="M21 14v4" />
  </Icon>
);
