import { Geist_Mono, Manrope, Montserrat_Alternates } from 'next/font/google';
import './globals.css';
import { ThemeProvider } from '@teispace/next-themes';
import { cn } from '@/lib/utils';
import Footer from '@/components/footer';
import Header from '@/components/header';

import type { Metadata } from 'next';

const montserratAlternates = Montserrat_Alternates({
  variable: '--font-ma-sans',
  weight: '500',
  subsets: ['latin'],
});

const manrope = Manrope({ variable: '--font-manrope-sans', subsets: ['latin-ext'] });

const geistMono = Geist_Mono({
  variable: '--font-geist-mono',
  subsets: ['latin-ext'],
});

export const metadata: Metadata = {
  title: 'paslaptis',
  description: 'Fast and easy-to-use post-quantum file encryption and digital signing',
};

export default function RootLayout({ children }: LayoutProps<'/'>) {
  return (
    <html
      lang="en"
      className={cn(
        'h-full',
        'antialiased',
        geistMono.variable,
        manrope.variable,
        montserratAlternates.variable,
        'font-sans',
      )}
      suppressHydrationWarning
    >
      <body className="flex min-h-full flex-col items-center">
        <ThemeProvider
          attribute="class"
          defaultTheme="system"
          enableSystem
          disableTransitionOnChange
        >
          <Header />
          <main className="w-full max-w-3xl px-5">{children}</main>
          <Footer />
        </ThemeProvider>
      </body>
    </html>
  );
}
