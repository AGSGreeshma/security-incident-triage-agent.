"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";

import { signOut } from "@/lib/api";

const LINKS = [
  { href: "/queue", label: "Queue" },
  { href: "/metrics", label: "Metrics" },
  { href: "/audit", label: "Audit" },
];

export function Nav() {
  const pathname = usePathname();
  const router = useRouter();
  if (pathname === "/login") return null;

  return (
    <header className="border-b border-ink-800 bg-ink-900/80">
      <div className="mx-auto flex w-full max-w-[1400px] items-center gap-6 px-6 py-3">
        <Link href="/queue" className="flex items-baseline gap-2">
          <span className="font-mono text-sm font-bold tracking-tight text-ink-100">
            gamma/triage
          </span>
          <span className="text-xs text-ink-500">analyst console</span>
        </Link>
        <nav className="flex items-center gap-1" aria-label="main">
          {LINKS.map((link) => {
            const active = pathname === link.href || pathname.startsWith(`${link.href}/`);
            return (
              <Link
                key={link.href}
                href={link.href}
                aria-current={active ? "page" : undefined}
                className={`rounded px-3 py-1.5 text-sm ${
                  active
                    ? "bg-ink-800 text-ink-100"
                    : "text-ink-400 hover:bg-ink-850 hover:text-ink-200"
                }`}
              >
                {link.label}
              </Link>
            );
          })}
        </nav>
        <div className="ml-auto flex items-center gap-3">
          <span className="hidden text-xs text-ink-500 md:inline">
            read-only session · approvals need a separate credential
          </span>
          <button
            type="button"
            className="btn btn-quiet py-1.5"
            onClick={async () => {
              await signOut();
              router.replace("/login");
              router.refresh();
            }}
          >
            Sign out
          </button>
        </div>
      </div>
    </header>
  );
}
