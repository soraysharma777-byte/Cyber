import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "FROGÉ Sentinel",
  description: "AI-assisted defensive security operations",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
