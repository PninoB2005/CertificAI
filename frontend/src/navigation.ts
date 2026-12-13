/**
 * Navigation model: the single source of truth for sidebar items and routes.
 *
 * The sidebar (R17.1) and the router both read this list so a page and its nav
 * entry can never drift apart. `adminOnly` marks the Administration entry,
 * which is shown only to administrators (R17.1).
 */
import {
  LayoutDashboard,
  Fingerprint,
  FileBadge,
  FilePlus2,
  PenLine,
  ShieldCheck,
  History,
  BrainCircuit,
  Settings,
  ShieldAlert,
  type LucideIcon,
} from "lucide-react";

export interface NavItem {
  /** Route path under the authenticated layout. */
  path: string;
  /** Sidebar label (R17.1). */
  label: string;
  /** Icon rendered beside the label. */
  icon: LucideIcon;
  /** When true, the item is visible only to administrators (R17.1). */
  adminOnly?: boolean;
}

/** Sidebar items in the order required by R17.1. */
export const NAV_ITEMS: NavItem[] = [
  { path: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { path: "/identity", label: "My Digital Identity", icon: Fingerprint },
  { path: "/certificates", label: "My Certificates", icon: FileBadge },
  { path: "/certificates/request", label: "Request Certificate", icon: FilePlus2 },
  { path: "/sign", label: "Sign Document", icon: PenLine },
  { path: "/verify", label: "Verify Signature", icon: ShieldCheck },
  { path: "/history", label: "History", icon: History },
  { path: "/ai", label: "Artificial Intelligence", icon: BrainCircuit },
  { path: "/admin", label: "Administration", icon: ShieldAlert, adminOnly: true },
  { path: "/settings", label: "Settings", icon: Settings },
];

/** Items visible for a given admin flag (R17.1 role gating). */
export function visibleNavItems(isAdmin: boolean): NavItem[] {
  return NAV_ITEMS.filter((item) => !item.adminOnly || isAdmin);
}
