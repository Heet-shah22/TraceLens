import './style.css';

export const metadata = {
  title: 'TraceLens | Investigation workspace',
  description: 'Local security event analysis and evidence review'
};

export default function Layout({
  children
}: {
  children: React.ReactNode;
}) {
  return <html lang="en">
    <body>{children}</body>
  </html>;
}
