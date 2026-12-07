import type { Metadata, Viewport } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { MotionConfig } from "motion/react";
import "./globals.css";
import { CursorLight } from "@/components/ui/cursor-light";
import { Toaster } from "@/components/ui/toast";
import { DESCRIPTION, GITHUB, KEYWORDS, OPEN_GRAPH, SHORT_DESCRIPTION, SITE_NAME, SITE_URL, TITLE } from "@/lib/site";

const sans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const mono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: { default: TITLE, template: "%s · Veyl" },
  description: DESCRIPTION,
  applicationName: SITE_NAME,
  keywords: KEYWORDS,
  category: "security",
  authors: [{ name: "Veyl contributors", url: GITHUB }],
  creator: "Veyl contributors",
  publisher: "Veyl",
  robots: { index: true, follow: true, googleBot: { index: true, follow: true, "max-image-preview": "large", "max-snippet": -1, "max-video-preview": -1 } },
  // No canonical or og:url here: they would be inherited by every page, and any metadata URL breaks prerendering of the catch-all /app and /demo routes.
  openGraph: OPEN_GRAPH,
  twitter: { card: "summary_large_image", title: TITLE, description: SHORT_DESCRIPTION },
  formatDetection: { telephone: false, email: false, address: false },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#0b1017" },
    { media: "(prefers-color-scheme: light)", color: "#eef3f6" },
  ],
};

// Applies the stored theme before paint. Dark is the default for a security console.
const themeScript = `try{var q=new URLSearchParams(location.search).get("theme");var t=q==="light"||q==="dark"?q:localStorage.getItem("veyl-theme");if(!t)t="dark";if(t==="system")t=matchMedia("(prefers-color-scheme: light)").matches?"light":"dark";document.documentElement.dataset.theme=t}catch(e){document.documentElement.dataset.theme="dark"}`;

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" data-theme="dark" className={`${sans.variable} ${mono.variable}`} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body className="min-h-dvh">
        <div className="environment" aria-hidden />
        <CursorLight />
        <MotionConfig reducedMotion="user">
          <Toaster>{children}</Toaster>
        </MotionConfig>
      </body>
    </html>
  );
}
