import type { Metadata } from "next";
import { DESCRIPTION, FAQS, GITHUB, OPEN_GRAPH, SITE_NAME, SITE_URL, jsonLd } from "@/lib/site";
import { Hero, Nav, Reveals } from "@/components/landing/hero";
import { Benchmarks, FAQ, Footer, Limitations, NotAI, OpenSource, Pricing, ProductPreview, ReplayTeaser, Security, Sensors } from "@/components/landing/sections";

export const metadata: Metadata = { alternates: { canonical: "/" }, openGraph: { ...OPEN_GRAPH, url: "/" } };

const structuredData = {
  "@context": "https://schema.org",
  "@graph": [
    { "@type": "WebSite", "@id": `${SITE_URL}/#website`, url: SITE_URL, name: SITE_NAME, description: DESCRIPTION, inLanguage: "en" },
    { "@type": "Organization", "@id": `${SITE_URL}/#org`, name: SITE_NAME, url: SITE_URL, logo: `${SITE_URL}/icon.svg`, sameAs: [GITHUB] },
    {
      "@type": "SoftwareApplication",
      "@id": `${SITE_URL}/#app`,
      name: SITE_NAME,
      description: DESCRIPTION,
      url: SITE_URL,
      applicationCategory: "SecurityApplication",
      operatingSystem: "Linux, Docker, Web",
      isAccessibleForFree: true,
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
      publisher: { "@id": `${SITE_URL}/#org` },
      featureList: ["Behavioural detection of autonomous attackers", "Log-only Vercel Firewall sensor rules", "Protection Delta reporting", "Attack Replay", "Shadow Mode", "Native, expiring firewall guards", "Tamper-evident audit log", "Self-hosting with Docker Compose"],
    },
    {
      "@type": "SoftwareSourceCode",
      name: `${SITE_NAME} source code`,
      codeRepository: GITHUB,
      license: "https://www.apache.org/licenses/LICENSE-2.0",
      programmingLanguage: ["Go", "TypeScript"],
      targetProduct: { "@id": `${SITE_URL}/#app` },
    },
    {
      "@type": "FAQPage",
      mainEntity: FAQS.map(([q, a]) => ({ "@type": "Question", name: q, acceptedAnswer: { "@type": "Answer", text: a } })),
    },
  ],
};

export default function Home() {
  return (
    <div className="relative z-10">
      <script type="application/ld+json" dangerouslySetInnerHTML={jsonLd(structuredData)} />
      <Nav />
      <main>
        <Hero />
        <ProductPreview />
        <Sensors />
        <ReplayTeaser />
        <NotAI />
        <Benchmarks />
        <Security />
        <Limitations />
        <OpenSource />
        <Pricing />
        <FAQ />
      </main>
      <Footer />
      <Reveals />
    </div>
  );
}
