import type { Metadata, Viewport } from "next";
import PwaInstallButton from "./pwa-install-button";
import "./globals.css";

export const metadata: Metadata = {
  title: "FROGÉ Sentinel",
  description: "AI-assisted defensive security operations",
  applicationName: "FROGÉ Sentinel",
  manifest: "/manifest.webmanifest",
  appleWebApp: {
    capable: true,
    statusBarStyle: "black-translucent",
    title: "FROGÉ Sentinel",
  },
  icons: {
    icon: [
      { url: "/icons/icon-192.png", sizes: "192x192", type: "image/png" },
      { url: "/icons/icon-512.png", sizes: "512x512", type: "image/png" },
    ],
    apple: "/icons/icon-192.png",
  },
};

export const viewport: Viewport = {
  themeColor: "#080d13",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <PwaInstallButton />
        {children}
      </body>
    </html>
  );
}
