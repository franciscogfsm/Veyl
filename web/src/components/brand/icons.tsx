import type { SVGProps } from "react";

/**
 * Veyl's own icon set. 24px grid, sharp miter joins and square ends to match the faceted mark;
 * shields reuse the mark's chevron. Each icon is a list of path data drawn with currentColor.
 * A leading "F" fills that path instead of stroking it.
 */
const D = {
  Activity: ["M2 12 H6 L9 5 L15 19 L18 12 H22"],
  ArrowLeft: ["M20 12 H4.5", "M10 6 L4 12 L10 18"],
  ArrowRight: ["M4 12 H19.5", "M14 6 L20 12 L14 18"],
  ArrowUpRight: ["M6.5 17.5 L17 7", "M8 6.5 H17.5 V16"],
  BarChart3: ["M3.5 20.5 H20.5", "M7 16.5 V11", "M12 16.5 V4.5", "M17 16.5 V8"],
  BookOpen: ["M2.5 5 H9 L12 7 L15 5 H21.5 V18 H15 L12 20 L9 18 H2.5 Z", "M12 7 V20"],
  Check: ["M4.5 12.5 L9.5 17.5 L19.5 6.5"],
  ChevronDown: ["M6 9 L12 15 L18 9"],
  CircleAlert: ["M12 2.5 L20.5 7.25 V16.75 L12 21.5 L3.5 16.75 V7.25 Z", "M12 7.5 V12.5", "M12 16 V16.1"],
  Code2: ["M8 7 L3 12 L8 17", "M16 7 L21 12 L16 17", "M14 4.5 L10 19.5"],
  Container: ["M12 2.5 L20.5 7 V17 L12 21.5 L3.5 17 V7 Z", "M3.5 7 L12 11.5 L20.5 7", "M12 11.5 V21.5"],
  Copy: ["M8.5 8.5 H20 V20 H8.5 Z", "M15.5 8.5 V4 H4 V15.5 H8.5"],
  CreditCard: ["M2.5 5.5 H21.5 V18.5 H2.5 Z", "M2.5 10 H21.5", "M6 14.5 H10"],
  Crosshair: ["M12 7 L17 12 L12 17 L7 12 Z", "M12 2.5 V6", "M12 18 V21.5", "M2.5 12 H6", "M18 12 H21.5", "M12 12 V12.1"],
  Dashboard: ["M3 4 H18 L21 7 V20 H3 Z", "M3 9 H21", "M7 16 L10.5 12.5 L13.5 15 L17 12"],
  Download: ["M12 3.5 V15", "M7 10.5 L12 15.5 L17 10.5", "M4 20.5 H20"],
  Eye: ["M2 12 L8 6 H16 L22 12 L16 18 H8 Z", "M12 9 L15 12 L12 15 L9 12 Z"],
  FileClock: ["M10.5 21.5 H4.5 V2.5 H14 L19 7.5 V10", "M14 2.5 V7.5 H19", "M13 17 A4 4 0 1 0 21 17 A4 4 0 1 0 13 17 Z", "M17 15 V17 L18.5 18.5"],
  FileLock2: ["M9.5 21.5 H4.5 V2.5 H14 L19 7.5 V11", "M14 2.5 V7.5 H19", "M12 15.5 H20.5 V21.5 H12 Z", "M14 15.5 V12.5 H18.5 V15.5"],
  Flame: ["M12 2.5 L18.5 11 V16 L12 21.5 L5.5 16 V11 L9 14 Z", "M12 12.5 L14.5 16 L12 19 L9.5 16 Z"],
  Gauge: ["M4 18.5 A9 9 0 1 1 20 18.5", "M12 15 L16.5 9.5", "M12 15 V15.1"],
  GitPullRequest: ["M4 3 H8 V7 H4 Z", "M4 17 H8 V21 H4 Z", "M16 17 H20 V21 H16 Z", "M6 7 V17", "M18 17 V8 H12.5", "M15 5.5 L12.5 8 L15 10.5"],
  Info: ["M12 2.5 L20.5 7.25 V16.75 L12 21.5 L3.5 16.75 V7.25 Z", "M12 11 V16.5", "M12 7.5 V7.6"],
  KeyRound: ["M2.5 12 L5 8 H9.5 L12 12 L9.5 16 H5 Z", "M12 12 H21.5", "M17.5 12 V15", "M21 12 V14.5"],
  Layers: ["M12 3 L21.5 8 L12 13 L2.5 8 Z", "M2.5 12 L12 17 L21.5 12", "M2.5 16 L12 21 L21.5 16"],
  LayoutGrid: ["M3.5 3.5 H10.5 V10.5 H3.5 Z", "M13.5 3.5 H20.5 V10.5 H13.5 Z", "M3.5 13.5 H10.5 V20.5 H3.5 Z", "M13.5 13.5 H20.5 V20.5 H13.5 Z"],
  Link2: ["M9 7 H6 L2.5 12 L6 17 H9", "M15 7 H18 L21.5 12 L18 17 H15", "M8 12 H16"],
  Lock: ["M4.5 10.5 H19.5 V21 H4.5 Z", "M8 10.5 V7 L12 3.5 L16 7 V10.5", "M12 14.5 V17"],
  LogIn: ["M14 3.5 H20 V20.5 H14", "M3 12 H14", "M10 8 L14 12 L10 16"],
  Menu: ["M3.5 6 H20.5", "M3.5 12 H20.5", "M3.5 18 H20.5"],
  Moon: ["M20 14.5 A8.5 8.5 0 1 1 9.5 4 A6.5 6.5 0 0 0 20 14.5 Z"],
  PanelLeft: ["M5 4 H19 A2 2 0 0 1 21 6 V18 A2 2 0 0 1 19 20 H5 A2 2 0 0 1 3 18 V6 A2 2 0 0 1 5 4 Z", "M9 4 V20"],
  OctagonX: ["M8.25 3 H15.75 L21 8.25 V15.75 L15.75 21 H8.25 L3 15.75 V8.25 Z", "M9 9 L15 15", "M15 9 L9 15"],
  Pause: ["FM6 5 H10 V19 H6 Z", "FM14 5 H18 V19 H14 Z"],
  Play: ["FM7 4.5 L19.5 12 L7 19.5 Z"],
  Plug: ["M9 2.5 V7", "M15 2.5 V7", "M6 7 H18 V12 L14 16 H10 L6 12 Z", "M12 16 V21.5"],
  Plus: ["M12 4.5 V19.5", "M4.5 12 H19.5"],
  Radio: ["M8.5 8.5 L5 12 L8.5 15.5", "M15.5 8.5 L19 12 L15.5 15.5", "M5.5 5 L1.5 12 L5.5 19", "M18.5 5 L22.5 12 L18.5 19", "M12 12 V12.1"],
  RotateCcw: ["M3.5 4 V9.5 H9", "M4 9.5 A8.5 8.5 0 1 1 3.8 14.5"],
  Route: ["M4 3 H8.5 V7.5 H4 Z", "M15.5 16.5 H20 V21 H15.5 Z", "M6.25 7.5 V12 H17.75 V16.5"],
  Scale: ["M12 3.5 V20.5", "M7 20.5 H17", "M4 7 H20", "M4 7 L1.5 13 H6.5 Z", "M20 7 L17.5 13 H22.5 Z"],
  Search: ["M3.5 10.5 A7 7 0 1 0 17.5 10.5 A7 7 0 1 0 3.5 10.5 Z", "M15.5 15.5 L21 21"],
  Server: ["M3.5 4 H20.5 V10 H3.5 Z", "M3.5 14 H20.5 V20 H3.5 Z", "M7 7 V7.1", "M7 17 V17.1", "M11 7 H17", "M11 17 H17"],
  Settings: ["M3.5 6 H20.5", "M3.5 12 H20.5", "M3.5 18 H20.5", "FM6.5 4 H9.5 V8 H6.5 Z", "FM14.5 10 H17.5 V14 H14.5 Z", "FM9.5 16 H12.5 V20 H9.5 Z"],
  Shield: ["M4 3.5 H20 V10.5 L12 21 L4 10.5 Z", "M8.5 7.5 L12 13.5 L15.5 7.5"],
  ShieldCheck: ["M4 3.5 H20 V10.5 L12 21 L4 10.5 Z", "M8.5 10 L11 12.5 L15.5 8"],
  ShieldOff: ["M4 3.5 H20 V10.5 L12 21 L4 10.5 Z", "M2.5 2.5 L21.5 21.5"],
  Sparkles: ["M11 3.5 L12.8 10.2 L19.5 12 L12.8 13.8 L11 20.5 L9.2 13.8 L2.5 12 L9.2 10.2 Z", "M19 2.5 V7", "M16.75 4.75 H21.25"],
  Sun: ["M12 7.5 L16.5 12 L12 16.5 L7.5 12 Z", "M12 2 V4.5", "M12 19.5 V22", "M2 12 H4.5", "M19.5 12 H22", "M5 5 L6.75 6.75", "M17.25 17.25 L19 19", "M5 19 L6.75 17.25", "M17.25 6.75 L19 5"],
  TriangleAlert: ["M12 3 L22 20.5 H2 Z", "M12 9.5 V14", "M12 17 V17.1"],
  Undo2: ["M9 14 L4 9 L9 4", "M4 9 H14.5 A5.5 5.5 0 0 1 14.5 20 H11"],
  X: ["M6 6 L18 18", "M18 6 L6 18"],
} as const;

export type IconProps = SVGProps<SVGSVGElement> & { strokeWidth?: number };
export type Icon = (p: IconProps) => React.JSX.Element;

function make(name: keyof typeof D): Icon {
  const paths = D[name];
  const C = ({ strokeWidth = 1.75, ...p }: IconProps) => (
    <svg viewBox="0 0 24 24" width={24} height={24} fill="none" stroke="currentColor" strokeWidth={strokeWidth} strokeLinejoin="miter" strokeLinecap="square" aria-hidden {...p}>
      {paths.map((d) => (d[0] === "F" ? <path key={d} d={d.slice(1)} fill="currentColor" stroke="none" /> : <path key={d} d={d} />))}
    </svg>
  );
  C.displayName = name;
  return C;
}

export const Activity = make("Activity");
export const ArrowLeft = make("ArrowLeft");
export const ArrowRight = make("ArrowRight");
export const ArrowUpRight = make("ArrowUpRight");
export const BarChart3 = make("BarChart3");
export const BookOpen = make("BookOpen");
export const Check = make("Check");
export const ChevronDown = make("ChevronDown");
export const CircleAlert = make("CircleAlert");
export const Code2 = make("Code2");
export const Container = make("Container");
export const Copy = make("Copy");
export const CreditCard = make("CreditCard");
export const Crosshair = make("Crosshair");
export const Dashboard = make("Dashboard");
export const Download = make("Download");
export const Eye = make("Eye");
export const FileClock = make("FileClock");
export const FileLock2 = make("FileLock2");
export const Flame = make("Flame");
export const Gauge = make("Gauge");
export const GitPullRequest = make("GitPullRequest");
export const Info = make("Info");
export const KeyRound = make("KeyRound");
export const Layers = make("Layers");
export const LayoutGrid = make("LayoutGrid");
export const Link2 = make("Link2");
export const Lock = make("Lock");
export const LogIn = make("LogIn");
export const Menu = make("Menu");
export const PanelLeft = make("PanelLeft");
export const Moon = make("Moon");
export const OctagonX = make("OctagonX");
export const Pause = make("Pause");
export const Play = make("Play");
export const Plug = make("Plug");
export const Plus = make("Plus");
export const Radio = make("Radio");
export const RotateCcw = make("RotateCcw");
export const Route = make("Route");
export const Scale = make("Scale");
export const Search = make("Search");
export const Server = make("Server");
export const Settings = make("Settings");
export const Shield = make("Shield");
export const ShieldCheck = make("ShieldCheck");
export const ShieldOff = make("ShieldOff");
export const Sparkles = make("Sparkles");
export const Sun = make("Sun");
export const TriangleAlert = make("TriangleAlert");
export const Undo2 = make("Undo2");
export const X = make("X");
