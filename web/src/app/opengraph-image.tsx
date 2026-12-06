import { ImageResponse } from "next/og";

export const alt = "Veyl. Invisible by design. Stop autonomous threats without touching your application.";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default async function Image() {
  return new ImageResponse(
    (
      <div style={{ width: "100%", height: "100%", display: "flex", flexDirection: "column", justifyContent: "space-between", padding: 80, background: "radial-gradient(900px 500px at 10% -10%, rgba(97,147,170,0.35), transparent 60%), radial-gradient(700px 400px at 100% 0%, rgba(198,232,244,0.10), transparent 60%), #0B1017", color: "#E6F1F6", fontFamily: "sans-serif" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 18 }}>
          <svg width="64" height="64" viewBox="0 0 48 48"><path d="M5 9 L24 40 L43 9 H33 L24 25 L15 9 Z" fill="#c6e8f4" /><path d="M15 9 L24 25 L33 9 L24 15 Z" fill="#6193aa" /></svg>
          <span style={{ fontSize: 44, fontWeight: 700, letterSpacing: -2 }}>veyl</span>
        </div>
        <div style={{ display: "flex", flexDirection: "column" }}>
          <span style={{ fontSize: 92, fontWeight: 700, letterSpacing: -5, lineHeight: 1 }}>Invisible by design.</span>
          <span style={{ fontSize: 34, color: "#9CA8B6", marginTop: 24, letterSpacing: -1 }}>Stop autonomous threats. Without touching your application.</span>
        </div>
        <div style={{ display: "flex", gap: 28, fontSize: 24, color: "#6193AA" }}>
          <span>0 proxies</span><span>·</span><span>0 DNS changes</span><span>·</span><span>0 lines of code</span><span>·</span><span>Detect attacks. Not AI.</span>
        </div>
      </div>
    ),
    size,
  );
}
