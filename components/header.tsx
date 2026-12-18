import Image from 'next/image';

export default function Header() {
  return (
    <header className="w-full max-w-3xl px-5 py-6">
      <Image
        src="logo.svg"
        alt="logo"
        width="120"
        height="40"
        className="pointer-events-none h-10 w-30"
      />
    </header>
  );
}
