import React from 'react';
import { fireEvent, render, screen } from '@testing-library/react-native';
import VerifyCodeScreen from './VerifyCodeScreen';
import { VerificationService } from '../services/VerificationService';

jest.mock('../services/VerificationService', () => ({
  VerificationService: { verifyCode: jest.fn(), lookupPayee: jest.fn() },
}));

const mockVerify = VerificationService.verifyCode as jest.Mock;

// This testing-library build makes fireEvent async — always await it.
async function enterCode(code: string): Promise<void> {
  await fireEvent.changeText(screen.getByLabelText('Code input'), code);
}

describe('VerifyCodeScreen', () => {
  beforeEach(() => mockVerify.mockReset());

  it('does nothing on empty input', async () => {
    await render(<VerifyCodeScreen />);
    await fireEvent.press(screen.getByText('Verify'));
    expect(mockVerify).not.toHaveBeenCalled();
  });

  it('shows GENUINE for an admit verdict', async () => {
    mockVerify.mockResolvedValue({ signature: 'valid', verdict: 'admit' });
    await render(<VerifyCodeScreen />);
    await enterCode('FF1.abc.def');
    await fireEvent.press(screen.getByText('Verify'));
    await screen.findByText('GENUINE');
    expect(mockVerify).toHaveBeenCalledWith('FF1.abc.def');
  });

  it('shows COUNTERFEIT for a rejected verdict', async () => {
    mockVerify.mockResolvedValue({ signature: 'invalid', verdict: 'reject',
      detail: 'forged' });
    await render(<VerifyCodeScreen />);
    await enterCode('FF1.x.y');
    await fireEvent.press(screen.getByText('Verify'));
    await screen.findByText('COUNTERFEIT');
    expect(screen.getByText('forged')).toBeTruthy();
  });

  it('shows UNVERIFIED when the service is unreachable', async () => {
    mockVerify.mockRejectedValue(new Error('network down'));
    await render(<VerifyCodeScreen />);
    await enterCode('FF1.x.y');
    await fireEvent.press(screen.getByText('Verify'));
    await screen.findByText('UNVERIFIED');
  });

  it('falls back to the reject label for unknown verdicts, without detail', async () => {
    mockVerify.mockResolvedValue({ signature: 'valid', verdict: 'something_new' });
    await render(<VerifyCodeScreen />);
    await enterCode('FF1.z.q');
    await fireEvent.press(screen.getByText('Verify'));
    await screen.findByText('COUNTERFEIT');
  });

  it('maps already_scanned to ALREADY USED', async () => {
    mockVerify.mockResolvedValue({ signature: 'valid',
      verdict: 'already_scanned', detail: 'admitted at 18:04' });
    await render(<VerifyCodeScreen />);
    await enterCode('FF1.a.b');
    await fireEvent.press(screen.getByText('Verify'));
    await screen.findByText('ALREADY USED');
    expect(screen.getByText('admitted at 18:04')).toBeTruthy();
  });

  it('trims whitespace before verifying', async () => {
    mockVerify.mockResolvedValue({ signature: 'valid', verdict: 'admit' });
    await render(<VerifyCodeScreen />);
    await enterCode('  FF1.padded.code  ');
    await fireEvent.press(screen.getByText('Verify'));
    await screen.findByText('GENUINE');
    expect(mockVerify).toHaveBeenCalledWith('FF1.padded.code');
  });
});
