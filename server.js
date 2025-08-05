// server.js - Fixed Backend API for contact form with proper CORS
const express = require('express');
const cors = require('cors');
const nodemailer = require('nodemailer');
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3001;

// Validate required environment variables
const requiredEnvVars = [
  'EMAIL_HOST',
  'EMAIL_PORT',
  'EMAIL_USER',
  'EMAIL_PASS',
  'RECIPIENT_EMAIL'
];

const missingEnvVars = requiredEnvVars.filter(envVar => !process.env[envVar]);
if (missingEnvVars.length > 0) {
  console.error('Missing required environment variables:', missingEnvVars.join(', '));
  process.exit(1);
}

// Security middleware
app.use(helmet({
  crossOriginResourcePolicy: { policy: "cross-origin" },
  crossOriginOpenerPolicy: { policy: "same-origin-allow-popups" }
}));

// CORS configuration - FIXED VERSION
const corsOptions = {
  origin: function (origin, callback) {
    console.log('Request origin:', origin);
    
    // Allow requests with no origin (like mobile apps, curl, Postman)
    if (!origin) {
      console.log('No origin - allowing request');
      return callback(null, true);
    }
    
    const allowedOrigins = [
      'https://jeffwebsite.onrender.com',           // Your frontend URL
      'https://jeffwebsitebackend.onrender.com',   // Your backend URL (for testing)
      'http://localhost:3000',                     // Development frontend
      'http://localhost:3001',                     // Development backend
      'http://127.0.0.1:3000',                    // Alternative localhost
      'http://127.0.0.1:3001'                     // Alternative localhost
    ];
    
    // Add FRONTEND_URL from environment if it exists
    if (process.env.FRONTEND_URL && !allowedOrigins.includes(process.env.FRONTEND_URL)) {
      allowedOrigins.push(process.env.FRONTEND_URL);
    }
    
    console.log('Allowed origins:', allowedOrigins);
    
    if (allowedOrigins.includes(origin)) {
      console.log('Origin approved:', origin);
      callback(null, true);
    } else {
      console.log('Origin rejected:', origin);
      callback(new Error(`CORS policy violation: Origin ${origin} not allowed`));
    }
  },
  credentials: true,
  optionsSuccessStatus: 200,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
  preflightContinue: false
};

// Apply CORS before other middleware
app.use(cors(corsOptions));

// Handle preflight requests explicitly
app.options('*', cors(corsOptions));

// Body parsing middleware
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));

// Rate limiting - more lenient for production testing
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // Increased to 10 requests per windowMs for contact form
  message: {
    error: 'Too many contact form submissions from this IP, please try again later.'
  },
  standardHeaders: true,
  legacyHeaders: false,
  skip: (req) => {
    // Skip rate limiting for health checks
    return req.path === '/health';
  }
});

// Create email transporter
const createTransporter = () => {
  return nodemailer.createTransporter({
    host: process.env.EMAIL_HOST,
    port: parseInt(process.env.EMAIL_PORT),
    secure: process.env.EMAIL_PORT === '465', // true for 465, false for other ports
    auth: {
      user: process.env.EMAIL_USER,
      pass: process.env.EMAIL_PASS,
    },
    tls: {
      rejectUnauthorized: false
    }
  });
};

// Validate email format
const isValidEmail = (email) => {
  const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  return emailRegex.test(email);
};

// Validate phone format (basic validation)
const isValidPhone = (phone) => {
  const phoneRegex = /^[\+]?[1-9][\d]{0,15}$/;
  return phoneRegex.test(phone.replace(/[\s\-\(\)]/g, ''));
};

// Sanitize input to prevent injection
const sanitizeInput = (input) => {
  if (typeof input !== 'string') return input;
  return input.replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '')
              .replace(/[<>]/g, '')
              .trim();
};

// Root endpoint - helpful for testing
app.get('/', (req, res) => {
  res.json({
    message: 'Jeff Thibodeau Real Estate Contact API',
    status: 'running',
    timestamp: new Date().toISOString(),
    endpoints: [
      'GET /health - Health check',
      'POST /api/contact - Submit contact form'
    ]
  });
});

// Health check endpoint
app.get('/health', (req, res) => {
  res.status(200).json({ 
    status: 'OK', 
    timestamp: new Date().toISOString(),
    env: process.env.NODE_ENV || 'development'
  });
});

// CORS test endpoint
app.get('/api/test-cors', (req, res) => {
  res.json({
    message: 'CORS is working!',
    origin: req.get('Origin'),
    timestamp: new Date().toISOString()
  });
});

// Contact form endpoint
app.post('/api/contact', limiter, async (req, res) => {
  console.log('Contact form submission received:', {
    origin: req.get('Origin'),
    userAgent: req.get('User-Agent'),
    ip: req.ip,
    body: { ...req.body, email: '***', phone: '***' } // Log without sensitive data
  });

  try {
    const { name, email, phone, message, property } = req.body;

    // Validate required fields
    if (!name || !email || !phone) {
      return res.status(400).json({
        error: 'Missing required fields: name, email, and phone are required.'
      });
    }

    // Validate email format
    if (!isValidEmail(email)) {
      return res.status(400).json({
        error: 'Invalid email format.'
      });
    }

    // Validate phone format
    if (!isValidPhone(phone)) {
      return res.status(400).json({
        error: 'Invalid phone number format.'
      });
    }

    // Sanitize inputs
    const sanitizedData = {
      name: sanitizeInput(name),
      email: sanitizeInput(email),
      phone: sanitizeInput(phone),
      message: sanitizeInput(message || ''),
      property: property ? {
        address: sanitizeInput(property.address || ''),
        price: property.price || '',
        mlsNumber: sanitizeInput(property.mlsNumber || ''),
        badge: sanitizeInput(property.badge || '')
      } : null
    };

    // Create email content
    const emailSubject = property 
      ? `New Property Inquiry - ${sanitizedData.property.address}`
      : 'New Contact Form Submission';

    const emailContent = `
      <h2>New Contact Form Submission</h2>
      
      <h3>Contact Information:</h3>
      <p><strong>Name:</strong> ${sanitizedData.name}</p>
      <p><strong>Email:</strong> ${sanitizedData.email}</p>
      <p><strong>Phone:</strong> ${sanitizedData.phone}</p>
      
      ${sanitizedData.property ? `
        <h3>Property Information:</h3>
        <p><strong>Address:</strong> ${sanitizedData.property.address}</p>
        <p><strong>Price:</strong> ${sanitizedData.property.price}</p>
        <p><strong>MLS Number:</strong> ${sanitizedData.property.mlsNumber}</p>
        <p><strong>Listing Type:</strong> ${sanitizedData.property.badge}</p>
      ` : ''}
      
      ${sanitizedData.message ? `
        <h3>Message:</h3>
        <p>${sanitizedData.message.replace(/\n/g, '<br>')}</p>
      ` : ''}
      
      <hr>
      <p><small>Submitted on: ${new Date().toLocaleString('en-CA', { 
        timeZone: 'America/Toronto',
        year: 'numeric',
        month: 'long',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit'
      })} (Eastern Time)</small></p>
    `;

    // Create transporter and send email
    const transporter = createTransporter();
    
    const mailOptions = {
      from: `"${process.env.SITE_NAME || 'Real Estate Website'}" <${process.env.EMAIL_USER}>`,
      to: process.env.RECIPIENT_EMAIL,
      replyTo: sanitizedData.email,
      subject: emailSubject,
      html: emailContent,
      text: emailContent.replace(/<[^>]*>/g, '').replace(/&nbsp;/g, ' ') // Strip HTML for text version
    };

    console.log('Attempting to send email...');
    
    // Send email
    const info = await transporter.sendMail(mailOptions);
    
    console.log('Email sent successfully:', {
      messageId: info.messageId,
      from: sanitizedData.email,
      name: sanitizedData.name,
      property: sanitizedData.property?.address || 'General inquiry',
      timestamp: new Date().toISOString()
    });

    // Send success response
    res.status(200).json({
      success: true,
      message: 'Contact form submitted successfully. Jeff will be in touch with you soon!',
      messageId: info.messageId
    });

  } catch (error) {
    console.error('Contact form error:', {
      error: error.message,
      stack: error.stack,
      timestamp: new Date().toISOString()
    });

    // Send error response
    res.status(500).json({
      error: 'Failed to send message. Please try again or contact Jeff directly.',
      details: process.env.NODE_ENV === 'development' ? error.message : undefined
    });
  }
});

// 404 handler for undefined routes
app.use('*', (req, res) => {
  console.log(`404 - Route not found: ${req.method} ${req.originalUrl}`);
  res.status(404).json({
    error: 'Endpoint not found',
    requestedUrl: req.originalUrl,
    method: req.method,
    availableEndpoints: [
      'GET / - API information',
      'GET /health - Health check',
      'GET /api/test-cors - CORS test',
      'POST /api/contact - Submit contact form'
    ]
  });
});

// Global error handler
app.use((error, req, res, next) => {
  console.error('Unhandled error:', {
    error: error.message,
    stack: error.stack,
    url: req.url,
    method: req.method,
    timestamp: new Date().toISOString()
  });

  // Handle CORS errors specifically
  if (error.message.includes('CORS policy violation')) {
    return res.status(403).json({
      error: 'CORS policy violation',
      message: error.message,
      allowedOrigins: [
        'https://jeffwebsite.onrender.com',
        'http://localhost:3000'
      ]
    });
  }

  res.status(500).json({
    error: 'Internal server error',
    details: process.env.NODE_ENV === 'development' ? error.message : undefined
  });
});

// Start server
app.listen(PORT, () => {
  console.log(`🚀 Contact form API server running on port ${PORT}`);
  console.log(`📧 Email service configured for: ${process.env.RECIPIENT_EMAIL}`);
  console.log(`🌍 CORS enabled for: https://jeffwebsite.onrender.com`);
  console.log(`🔒 Rate limiting: 10 requests per 15 minutes per IP`);
  console.log(`🏥 Health check available at: /health`);
  console.log(`🧪 CORS test available at: /api/test-cors`);
});