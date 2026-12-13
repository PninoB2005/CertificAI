/**
 * Minimal placeholder page component.
 *
 * Real pages (Dashboard, certificates, sign/verify, AI, admin, settings) are
 * implemented in later tasks (18, 24, 28, 30, 31). These stubs keep the shell
 * routable now and give later tasks a single seam to flesh out: each page file
 * renders this with its own title, and tests assert the title per route.
 */
import type { ReactNode } from "react";

export function PagePlaceholder({
  title,
  children,
}: {
  title: string;
  children?: ReactNode;
}) {
  return (
    <section>
      <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
        {title}
      </h2>
      <p className="mt-2 text-slate-600 dark:text-slate-400">
        This page is coming soon.
      </p>
      {children}
    </section>
  );
}
