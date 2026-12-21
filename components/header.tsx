import Image from 'next/image';

export default function Header() {
  return (
    <header className="w-full max-w-3xl px-5 pt-xl pb-sm text-center">
      <div className="group relative inline-block">
        <Image
          src="/logo.svg"
          alt="logo"
          width={250}
          height={40}
          className="pointer-events-none h-10 w-62.5 cursor-default select-none"
          preload
          fetchPriority="high"
        />
        <div
          className="pointer-events-none absolute inset-0 h-10 w-62.5 bg-linear-to-r from-primary to-primary-alternative opacity-0 transition-opacity duration-500 group-hover:opacity-100"
          style={{
            maskImage: 'url(/logo.svg)',
            WebkitMaskImage: 'url(/logo.svg)',
            maskSize: 'contain',
            maskRepeat: 'no-repeat',
            maskPosition: 'center',
          }}
        />
      </div>
    </header>
  );
}
