import { Hero, Nav, Reveals } from "@/components/landing/hero";
import { Benchmarks, FAQ, Footer, Limitations, NotAI, OpenSource, Pricing, ProductPreview, ReplayTeaser, Security, Sensors } from "@/components/landing/sections";

export default function Home() {
  return (
    <div className="relative z-10">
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
