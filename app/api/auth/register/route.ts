import { hashPassword } from "@/lib/auth";
import { prisma } from "@/lib/prisma";
import { NextResponse } from "next/server";

export async function POST(request: Request) {
    try {
        const body = await request.json();
        const { email, password } = body;

        if(!email || typeof email !== "string" || !email.includes("@")) {
            return NextResponse.json(
                { error: "Please provide a valid email address."},
                { status: 400 }
            );
        }

        if (!password || typeof password !== "string" || password.length < 8) {
            return NextResponse.json(
                { error: "Password must be at least 8 characters long." },
                { status: 400 }
            );
        }
        
        const existingUser = await prisma.user.findUnique({
            where: { email: email.toLowerCase() }
        });

        if (existingUser) {
        return NextResponse.json(
            { error: "A user with this email already exists." },
            { status: 409 } // 409 Conflict
        );   
        }

        const passwordHash = await hashPassword(password);

        const user = await prisma.user.create({
            data: {
                email: email.toLowerCase(),
                passwordHash,
            },
            select: {
                id: true,
                email: true,
                role: true,
                createdAt: true,
            },
        });

        return NextResponse.json(
            {
                message: "User registered successfully.",
                user,
            },
            { status: 201 } // 201 Created
            );
        } catch (error) {
            console.error("Registration error:", error);
            return NextResponse.json(
            { error: "An unexpected error occurred during registration." },
            { status: 500 }
            );

    }
}