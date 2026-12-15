import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import App from './App.jsx';

describe('App Phase 2 routing shell', () => {
  it('redirects unauthenticated visitors to the college sign-in page', () => {
    render(<App />);
    expect(screen.getByText(/Campus Lost & Found Portal/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Continue with Google/i })).toBeInTheDocument();
    expect(screen.getByText(/@drngpasc\.ac\.in/i)).toBeInTheDocument();
  });
});
