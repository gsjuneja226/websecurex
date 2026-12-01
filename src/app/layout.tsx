import type { Metadata } from "next";
import { Inter } from "next/font/google";
import "./globals.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
  display: "swap",
});

export const metadata: Metadata = {
  title: "WebSecureX – Website Security Scanner",
  description:
    "Instantly audit your website's security posture with WebSecureX. Check HTTP headers, TLS/SSL, DNS, exposed files, and more — free, fast, and non-intrusive.",
  keywords: ["website security scanner", "SSL checker", "HTTP headers", "HSTS", "CSP", "WebSecureX"],
  authors: [{ name: "Alisha" }],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className={`${inter.variable} h-full antialiased`}>
      <body className="min-h-full flex flex-col">{children}</body>
    </html>
  );
}
