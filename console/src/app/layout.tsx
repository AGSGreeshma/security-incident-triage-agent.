import type { Metadata } from "next";

import "./globals.css";
import { Nav } from "@/components/Nav";

export const metadata: Metadata = {
  title: "Triage console",
  description: "Analyst console for the security incident triage agent",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <div className="min-h-screen">
          <Nav />
          <main className="mx-auto w-full max-w-[1400px] px-6 py-6">{children}</main>
          <footer className="mx-auto w-full max-w-[1400px] px-6 pb-8 text-xs text-ink-500">
            Containment runs against a simulated environment. Approval is enforced by the
            API, never by this console.
          </footer>
        </div>
      </body>
    </html>
  );
}
