import type { Metadata } from "next";
import "./globals.css";
import "katex/dist/katex.min.css";
import { ThemeProvider } from "@/components/theme-provider";

const SITE_URL =
  process.env.NEXT_PUBLIC_SITE_URL?.replace(/\/$/, '') ??
  'https://soroban-zk-std.dev';

const OG_IMAGE = `${SITE_URL}/og-image.svg`;

export const metadata: Metadata = {
  title: {
    default: "Soroban-ZK-Std Docs",
    template: "%s · Soroban-ZK-Std",
  },
  description: "The Zero-Knowledge Standard for Stellar. High-performance, no_std ZK cryptography for Soroban smart contracts — Groth16, PLONK-KZG, Poseidon2, BN254.",
  metadataBase: new URL(SITE_URL),
  openGraph: {
    type: "website",
    siteName: "Soroban-ZK-Std",
    title: "Soroban-ZK-Std Docs",
    description: "The Zero-Knowledge Standard for Stellar. High-performance, no_std ZK cryptography for Soroban smart contracts — Groth16, PLONK-KZG, Poseidon2, BN254.",
    url: SITE_URL,
    images: [
      {
        url: OG_IMAGE,
        width: 1200,
        height: 630,
        alt: "Soroban-ZK-Std — The Zero-Knowledge Standard for Stellar",
        type: "image/svg+xml",
      },
    ],
  },
  twitter: {
    card: "summary_large_image",
    title: "Soroban-ZK-Std Docs",
    description: "The Zero-Knowledge Standard for Stellar. High-performance, no_std ZK cryptography for Soroban smart contracts — Groth16, PLONK-KZG, Poseidon2, BN254.",
    images: [OG_IMAGE],
  },
  alternates: {
    types: {
      'application/rss+xml': [
        {
          url: `${SITE_URL}/rss.xml`,
          title: 'Soroban-ZK-Std Changelog',
        },
      ],
    },
  },
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    // suppressHydrationWarning is required by next-themes on the html tag
    <html lang="en" className="scroll-smooth" suppressHydrationWarning>
      <body>
        <ThemeProvider
          attribute="class"
          defaultTheme="light"
          forcedTheme="light"
          disableTransitionOnChange
        >
          {children}
        </ThemeProvider>
      </body>
    </html>
  );
}
