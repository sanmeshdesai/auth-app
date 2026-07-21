import bcrypt from "bcryptjs";
import { jwtVerify, SignJWT } from "jose";

const JWT_SECRET = new TextEncoder().encode(
    process.env.JWT_SECRET || "fallback-dev-secret-change-me"
);

export async function hashPassword(password:string): Promise<string> {
    return await bcrypt.hash(password, 12);
}

export async function comparePassword(plainText: string, hashed: string) {
    return await bcrypt.compare(plainText, hashed)
}

export async function createAccessToken(payload: {
    userId: string;
    email: string;
    role: string;
}): Promise<string> {
    return new SignJWT({ ...payload })
        .setProtectedHeader({ alg: "HS256"})
        .setIssuedAt()
        .setExpirationTime("15m")
        .sign(JWT_SECRET);
}

export async function verifyAccessToken(token: string) {
    try {
        const { payload } = await jwtVerify(token, JWT_SECRET);
        return payload;
    } catch {
        return null;
    }
}