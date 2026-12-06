import type { Metadata, Viewport } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";
import { CursorLight } from "@/components/ui/cursor-light";
import { Toaster } from "@/components/ui/toast";

const sans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const mono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

const site = process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3000";

export const metadata: Metadata = {
  metadataBase: new URL(site),
  title: { default: "Veyl — Invisible by design.", template: "%s · Veyl" },
  description:
    "Veyl enhances your existing firewall with behavioural security intelligence, without adding another component to your request path.",
  openGraph: {
    title: "Veyl — Invisible by design.",
    description: "Stop autonomous threats. Without touching your application.",
    type: "website",
  },
  twitter: { card: "summary_large_image" },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#0b1017" },
    { media: "(prefers-color-scheme: light)", color: "#eef3f6" },
  ],
};

// Applies the stored theme before paint. Dark is the default for a security console.
const themeScript = `try{var t=localStorage.getItem("veyl-theme");if(!t)t="dark";document.documentElement.dataset.theme=t}catch(e){document.documentElement.dataset.theme="dark"}`;

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" data-theme="dark" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body className="min-h-dvh">
        <div className="environment" aria-hidden />
        <CursorLight />
        <Toaster>{children}</Toaster>
      </body>
    </html>
  );
}
