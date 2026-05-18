import "./globals.css";
import type { ReactNode } from "react";

export const metadata = {
  title: "OIDC PKCE Demo",
  description: "Mock Microsoft Entra ID Authorization Code Flow with PKCE demo"
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
