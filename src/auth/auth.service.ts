import {
  ConflictException,
  Injectable,
  UnauthorizedException,
  NotFoundException,
  BadRequestException,
} from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { InjectRepository } from '@nestjs/typeorm';
import { User } from 'src/users/entities/user.entity';
import { Repository } from 'typeorm';
import { SignupDto } from './dto/signup.dto';
import { LoginDto } from './dto/login.dto';
import { ForgotPasswordDto } from './dto/forgot-password.dto';
import { ResetPasswordDto } from './dto/reset-password.dto';
import { ChangePasswordDto } from './dto/change-password.dto';
import { ConfirmEmailDto } from './dto/confirm-email.dto';
import * as bcrypt from 'bcrypt';
import * as crypto from 'crypto';

@Injectable()
export class AuthService {
  constructor(
    @InjectRepository(User)
    private userRepository: Repository<User>,
    private jwtService: JwtService,
  ) {}

  async signup(signupDto: SignupDto) {
    const userExists = await this.userRepository.findOne({
      where: { email: signupDto.email },
    });

    if (userExists) {
      throw new ConflictException('User already exists');
    }

    const hashed = await bcrypt.hash(signupDto.password, 10);
    const emailVerificationToken = this.generateToken();

    const user = this.userRepository.create({
      firstName: signupDto.firstName,
      lastName: signupDto.lastName,
      email: signupDto.email,
      password: hashed,
      emailVerificationToken,
    });

    await this.userRepository.save(user);

    // TODO: Send email verification email
    // await this.sendEmailVerification(user.email, emailVerificationToken);

    return {
      message:
        'User created successfully. Please check your email to verify your account.',
      status: 'success',
      data: {
        id: user.id,
        email: user.email,
        isEmailVerified: user.isEmailVerified,
      },
    };
  }

  async login(loginDto: LoginDto) {
    const user = await this.userRepository.findOne({
      where: { email: loginDto.email },
    });

    if (!user || !(await bcrypt.compare(loginDto.password, user.password))) {
      throw new UnauthorizedException('Invalid credentials');
    }

    const payload = { email: user.email, sub: user.id };
    const token = this.jwtService.sign(payload);

    return {
      message: 'Login successful',
      status: 'success',
      data: {
        access_token: token,
        user: {
          id: user.id,
          email: user.email,
          isEmailVerified: user.isEmailVerified,
        },
      },
    };
  }

  async forgotPassword(forgotPasswordDto: ForgotPasswordDto) {
    const user = await this.userRepository.findOne({
      where: { email: forgotPasswordDto.email },
    });

    if (!user) {
      // Don't reveal if email exists or not for security
      return {
        message:
          'If an account with that email exists, a password reset link has been sent.',
        status: 'success',
      };
    }

    const resetToken = this.generateToken();
    const resetExpires = new Date(Date.now() + 3600000); // 1 hour

    user.resetPasswordToken = resetToken;
    user.resetPasswordExpires = resetExpires;
    await this.userRepository.save(user);

    // TODO: Send reset password email
    // await this.sendPasswordResetEmail(user.email, resetToken);

    return {
      message:
        'If an account with that email exists, a password reset link has been sent.',
      status: 'success',
    };
  }

  async resetPassword(resetPasswordDto: ResetPasswordDto) {
    const user = await this.userRepository.findOne({
      where: {
        resetPasswordToken: resetPasswordDto.token,
      },
    });

    if (
      !user ||
      !user.resetPasswordExpires ||
      user.resetPasswordExpires < new Date()
    ) {
      throw new BadRequestException('Invalid or expired reset token');
    }

    const hashedPassword = await bcrypt.hash(resetPasswordDto.password, 10);

    user.password = hashedPassword;
    user.resetPasswordToken = null;
    user.resetPasswordExpires = null;
    await this.userRepository.save(user);

    return {
      message: 'Password reset successful',
      status: 'success',
    };
  }

  async changePassword(userId: string, changePasswordDto: ChangePasswordDto) {
    const user = await this.userRepository.findOne({ where: { id: userId } });

    if (!user) {
      throw new NotFoundException('User not found');
    }

    const isCurrentPasswordValid = await bcrypt.compare(
      changePasswordDto.currentPassword,
      user.password,
    );

    if (!isCurrentPasswordValid) {
      throw new UnauthorizedException('Current password is incorrect');
    }

    const hashedNewPassword = await bcrypt.hash(
      changePasswordDto.newPassword,
      10,
    );
    user.password = hashedNewPassword;
    await this.userRepository.save(user);

    return {
      message: 'Password changed successfully',
      status: 'success',
    };
  }

  async confirmEmail(confirmEmailDto: ConfirmEmailDto) {
    const user = await this.userRepository.findOne({
      where: { emailVerificationToken: confirmEmailDto.token },
    });

    if (!user) {
      throw new BadRequestException('Invalid verification token');
    }

    if (user.isEmailVerified) {
      throw new BadRequestException('Email is already verified');
    }

    user.isEmailVerified = true;
    user.emailVerificationToken = null;
    await this.userRepository.save(user);

    return {
      message: 'Email verified successfully',
      status: 'success',
    };
  }

  async resendEmailConfirmation(email: string) {
    const user = await this.userRepository.findOne({ where: { email } });

    if (!user) {
      // Don't reveal if email exists or not for security
      return {
        message:
          'If an account with that email exists and is unverified, a verification email has been sent.',
        status: 'success',
      };
    }

    if (user.isEmailVerified) {
      throw new BadRequestException('Email is already verified');
    }

    const emailVerificationToken = this.generateToken();
    user.emailVerificationToken = emailVerificationToken;
    await this.userRepository.save(user);

    // TODO: Send email verification email
    // await this.sendEmailVerification(user.email, emailVerificationToken);

    return {
      message:
        'If an account with that email exists and is unverified, a verification email has been sent.',
      status: 'success',
    };
  }

  private generateToken(): string {
    return crypto.randomBytes(32).toString('hex');
  }

  // TODO: Implement email sending methods
  // private async sendEmailVerification(email: string, token: string) {
  //   // Implement email sending logic
  // }

  // private async sendPasswordResetEmail(email: string, token: string) {
  //   // Implement email sending logic
  // }
}
