// backend/src/controllers/authController.ts
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { Request, Response, NextFunction } from 'express';
import { PrismaClient } from '@prisma/client';
import { generateAccessToken, generateRefreshToken } from '../utils/jwt';
import { sendOTP } from '../services/smsService';

const prisma = new PrismaClient();

export const register = async (req: Request, res: Response) => {
  const { email, password, phone, name } = req.body;
  const hashed = await bcrypt.hash(password, 12);
  const user = await prisma.user.create({
    data: { email, phone, passwordHash: hashed, name }
  });
  // Send verification email/OTP (skipped for brevity)
  res.status(201).json({ message: 'User created. Please verify.' });
};

export const login = async (req: Request, res: Response) => {
  const { email, password } = req.body;
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user || !user.passwordHash || !(await bcrypt.compare(password, user.passwordHash))) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }
  const accessToken = generateAccessToken(user.id);
  const refreshToken = generateRefreshToken(user.id);
  // Store hashed refresh token in DB
  await prisma.refreshToken.create({
    data: { token: refreshToken, userId: user.id, expiresAt: new Date(Date.now() + 7*24*60*60*1000) }
  });
  res.json({ accessToken, refreshToken });
};

// OAuth callback placeholder (Google example)
export const googleCallback = async (req: any, res: Response) => {
  // After passport/google strategy, req.user contains profile
  const { id, displayName, emails } = req.user;
  let user = await prisma.user.findUnique({ where: { googleId: id } });
  if (!user) {
    user = await prisma.user.create({
      data: { googleId: id, name: displayName, email: emails[0].value }
    });
  }
  const accessToken = generateAccessToken(user.id);
  const refreshToken = generateRefreshToken(user.id);
  // ... store refresh token
  res.redirect(`/auth/callback?token=${accessToken}&refresh=${refreshToken}`);
};