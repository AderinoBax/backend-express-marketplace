const express = require('express');
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const prisma = new PrismaClient();
const app = express();

const port = process.env.PORT || 3000;
app.use(express.json()); 

const JWT_SECRET = process.env.JWT_SECRET || 'kunci_rahasia_sangat_aman_default';
const TOKEN_EXPIRY = '1d'; 
const SALT_ROUNDS = 10; 
const API_PREFIX = '/api';
const ROLES = {
    BUYER: 'BUYER',
    SELLER: 'SELLER',
    ADMIN: 'ADMIN'
};
const ORDER_STATUS = {
    PENDING: 'PENDING',
    PAID: 'PAID',
    PROCESSING: 'PROCESSING',
    SHIPPED: 'SHIPPED',
    DELIVERED: 'DELIVERED',
    CANCELLED: 'CANCELLED'
};

const DEFAULT_TAX_RATE = 0.11; 
const DEFAULT_TRANSACTION_FEE = 0.03; 

const authenticateToken = (req, res, next) => {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (token == null) {
        return res.status(401).json({ message: 'Akses ditolak. Token tidak disediakan.' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            
            return res.status(401).json({ message: 'Token tidak valid atau kadaluarsa.' });
        }
        //Aderino Arya Nanda ^_^
        req.user = user; 
        next();
    });
};

const checkRole = (allowedRoles) => (req, res, next) => {
    if (!req.user || !allowedRoles.includes(req.user.role)) {
        return res.status(403).json({ message: 'Akses terlarang. Peran tidak memiliki izin.' });
    }
    next();
};

const router = express.Router();
router.post('/auth/register', async (req, res) => {
    const { email, password, name, role } = req.body;
    const finalRole = Object.values(ROLES).includes(role) ? role : ROLES.BUYER;
    if (!email || !password || !name) {
        return res.status(400).json({ message: 'Email, kata sandi, dan nama wajib diisi.' });
    }
    try {
        const existingUser = await prisma.user.findUnique({ where: { email } });
        if (existingUser) {
            return res.status(409).json({ message: 'Registrasi Gagal. Email sudah terdaftar.' }); 
        }

        const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);
        const result = await prisma.$transaction(async (prisma) => {
            const newUser = await prisma.user.create({
                data: {
                    email,
                    password: hashedPassword,
                    name,
                    role: finalRole,
                },
            });
            
            if (finalRole === ROLES.SELLER) {
                await prisma.store.create({
                    data: {
                        userId: newUser.id,
                        name: `${name}'s Store`, 
                        slug: name.toLowerCase().replace(/\s/g, '-') + `-${newUser.id}`,
                    },
                });
            }
            return newUser;
        });
        
        const token = jwt.sign(
            { userId: result.id, email: result.email, role: result.role },
            JWT_SECRET,
            { expiresIn: TOKEN_EXPIRY }
        );

        res.status(201).json({
            message: 'Registrasi berhasil. Store (jika seller) berhasil dibuat.',
            token,
            user: { id: result.id, email: result.email, name: result.name, role: result.role }
        });

    } catch (error) {
        console.error('Error saat registrasi:', error);
        res.status(500).json({ message: 'Gagal melakukan registrasi.', error: error.message });
    }
});

router.post('/auth/login', async (req, res) => {
    const { email, password } = req.body;
    try {
        const user = await prisma.user.findUnique({ where: { email } });
        
        if (!user) {
            return res.status(401).json({ message: 'Login gagal. Email atau kata sandi salah.' });
        }

        const isPasswordValid = await bcrypt.compare(password, user.password);

        if (!isPasswordValid) {
            return res.status(401).json({ message: 'Login gagal. Email atau kata sandi salah.' });
        }
        
        const token = jwt.sign(
            { userId: user.id, email: user.email, role: user.role },
            JWT_SECRET,
            { expiresIn: TOKEN_EXPIRY }
        );

        res.status(200).json({
            message: 'Login berhasil.',
            token,
            user: { id: user.id, email: user.email, name: user.name, role: user.role }
        });

    } catch (error) {
        console.error('Error saat login:', error);
        res.status(500).json({ message: 'Gagal melakukan login.', error: error.message });
    }
});

router.get('/products', async (req, res) => {
    try {
        const products = await prisma.product.findMany({
            where: { status: 'ACTIVE' },
            select: {
                id: true, title: true, description: true, status: true,
                store: { select: { id: true, name: true, slug: true } },
                variants: { select: { id: true, price: true, stock: true, sku: true } },
            },
        });

        res.status(200).json({ message: 'Daftar produk aktif berhasil diambil', data: products });
    } catch (error) {
        console.error('Error saat mengambil produk:', error);
        res.status(500).json({ message: 'Gagal mengambil daftar produk.', error: error.message });
    }
});

router.post('/products', authenticateToken, checkRole([ROLES.SELLER, ROLES.ADMIN]), async (req, res) => {
    const { storeId, title, description, price, stock, sku, categoryId } = req.body;
    const userId = req.user.userId;

    if (!storeId || !title || !price || !stock || !sku) {
        return res.status(400).json({ message: 'Data produk (Store ID, Title, Price, Stock, SKU) wajib diisi.' });
    }

    try {
        
        const store = await prisma.store.findUnique({ where: { id: storeId } });
        if (!store || store.userId !== userId) {
            return res.status(403).json({ message: 'Akses terlarang. Anda bukan pemilik toko ini.' });
        }

        const newProduct = await prisma.$transaction(async (prisma) => {
            
            const product = await prisma.product.create({
                data: {
                    storeId, title, description,
                    categoryId: categoryId, 
                    status: 'DRAFT',
                },
            });
            
            const variant = await prisma.productVariant.create({
                data: {
                    productId: product.id,
                    price,
                    stock,
                    sku,
                },
            });

            return { product, variant };
        });

        res.status(201).json({
            message: 'Produk dan Varian berhasil dibuat. Status: DRAFT',
            product: newProduct.product,
            variant: newProduct.variant,
        });

    } catch (error) {
        console.error('Error saat membuat produk:', error);
        res.status(500).json({ message: 'Gagal membuat produk baru.', error: error.message });
    }
});

router.put('/products/:productId/status', authenticateToken, checkRole([ROLES.SELLER, ROLES.ADMIN]), async (req, res) => {
    const productId = parseInt(req.params.productId);
    const { newStatus } = req.body;
    const userId = req.user.userId;

    if (!['DRAFT', 'ACTIVE', 'ARCHIVED'].includes(newStatus)) {
        return res.status(400).json({ message: 'Status tidak valid.' });
    }

    try {
        const product = await prisma.product.findUnique({ 
            where: { id: productId },
            include: { store: true }
        });

        if (!product) {
            return res.status(404).json({ message: 'Produk tidak ditemukan.' });
        }

        
        if (req.user.role === ROLES.SELLER && product.store.userId !== userId) {
            return res.status(403).json({ message: 'Akses terlarang. Anda bukan pemilik produk ini.' });
        }

        const updatedProduct = await prisma.product.update({
            where: { id: productId },
            data: { status: newStatus },
        });

        res.status(200).json({
            message: `Status produk #${productId} berhasil diperbarui menjadi ${newStatus}.`,
            data: updatedProduct,
        });
    } catch (error) {
        console.error('Error saat memperbarui status produk:', error);
        res.status(500).json({ message: 'Gagal memperbarui status produk.', error: error.message });
    }
});

router.get('/cart/:userId', authenticateToken, checkRole([ROLES.BUYER, ROLES.ADMIN]), async (req, res) => {
    const userId = parseInt(req.params.userId);
    
    if (req.user.role === ROLES.BUYER && req.user.userId !== userId) {
        return res.status(403).json({ message: 'Akses terlarang. Anda hanya dapat melihat keranjang Anda sendiri.' });
    }

    try {
        const cart = await prisma.cart.findUnique({
            where: { userId },
            include: {
                items: {
                    include: {
                        productVariant: {
                            select: {
                                id: true,
                                sku: true,
                                price: true,
                                stock: true,
                                product: { select: { id: true, title: true, store: { select: { name: true } } } }
                            }
                        }
                    }
                }
            }
        });
        
        const subTotal = cart ? cart.items.reduce((sum, item) => sum + (item.quantity * item.productVariant.price), 0).toFixed(2) : '0.00';

        res.status(200).json({
            message: `Isi keranjang untuk User ID ${userId} berhasil diambil.`,
            data: { ...cart, subTotal: subTotal || '0.00' },
        });

    } catch (error) {
        console.error('Error saat mengambil keranjang:', error);
        res.status(500).json({ message: 'Gagal mengambil isi keranjang.', error: error.message });
    }
});

router.post('/cart', authenticateToken, checkRole([ROLES.BUYER, ROLES.ADMIN]), async (req, res) => {
    const { userId, productVariantId, quantity } = req.body;
    const currentUserId = req.user.userId;

    if (!userId || !productVariantId || quantity === undefined) {
        return res.status(400).json({ message: 'Payload tidak lengkap.' });
    }

    if (req.user.role === ROLES.BUYER && currentUserId !== userId) {
        return res.status(403).json({ message: 'Akses terlarang. Anda hanya dapat memanipulasi keranjang Anda sendiri.' });
    }

    try {
        const variant = await prisma.productVariant.findUnique({ where: { id: productVariantId } });
        if (!variant) {
            return res.status(404).json({ message: 'Varian produk tidak ditemukan.' });
        }
        
        if (quantity > variant.stock) {
            return res.status(400).json({ message: `Gagal. Stok hanya tersedia ${variant.stock}.` });
        }
        
        const cart = await prisma.cart.upsert({
            where: { userId },
            update: {},
            create: { userId },
        });

        if (quantity === 0) {
            
            await prisma.cartItem.deleteMany({
                where: { cartId: cart.id, productVariantId },
            });
            return res.status(200).json({ message: 'Item berhasil dihapus dari keranjang.' });
        } else {
            
            const cartItem = await prisma.cartItem.upsert({
                where: {
                    cartId_productVariantId: {
                        cartId: cart.id,
                        productVariantId,
                    },
                },
                update: { quantity },
                create: {
                    cartId: cart.id,
                    productVariantId,
                    quantity,
                },
            });
            return res.status(200).json({ message: 'Item keranjang berhasil diperbarui.', data: cartItem });
        }
    } catch (error) {
        console.error('Error memanipulasi keranjang:', error);
        res.status(500).json({ message: 'Gagal memanipulasi keranjang.', error: error.message });
    }
});

router.post('/orders', authenticateToken, checkRole([ROLES.BUYER, ROLES.ADMIN]), async (req, res) => {
    const { buyerId, storeId, shippingAddressId, items, shippingCost = 0, courierName = 'Standard', paymentMethod = 'Virtual Account' } = req.body;
    const currentUserId = req.user.userId;

    if (!buyerId || !storeId || !shippingAddressId || !items || items.length === 0) {
        return res.status(400).json({ message: 'Payload Checkout tidak lengkap.' });
    }
    
    if (req.user.role === ROLES.BUYER && currentUserId !== buyerId) {
        return res.status(403).json({ message: 'Akses terlarang. Anda hanya dapat checkout untuk diri Anda sendiri.' });
    }

    try {
        const orderResult = await prisma.$transaction(async (prisma) => {
            let totalAmount = 0;
            let totalItemsCost = 0;
            
            for (const item of items) {
                const variant = await prisma.productVariant.findUnique({ where: { id: item.variantId } });
                
                if (!variant || variant.stock < item.quantity) {
                    throw new Error(`Stok kurang untuk Varian ID ${item.variantId}. Stok tersedia: ${variant ? variant.stock : 0}.`);
                }
                
                totalItemsCost += item.quantity * variant.price;
            }
            const taxAmount = totalItemsCost * DEFAULT_TAX_RATE;
            const transactionFee = totalItemsCost * DEFAULT_TRANSACTION_FEE;
            totalAmount = totalItemsCost + taxAmount + transactionFee + shippingCost;
            const newOrder = await prisma.order.create({
                data: {
                    buyerId,
                    storeId,
                    shippingAddressId,
                    shippingCost,
                    courierName,
                    paymentMethod,
                    taxAmount,
                    transactionFee,
                    subTotal: totalItemsCost,
                    totalAmount,
                    status: ORDER_STATUS.PENDING,
                },
            });
            
            for (const item of items) {
                
                await prisma.orderItem.create({
                    data: {
                        orderId: newOrder.id,
                        productVariantId: item.variantId,
                        quantity: item.quantity,
                        priceAtPurchase: (await prisma.productVariant.findUnique({ where: { id: item.variantId } })).price,
                    },
                });
                
                await prisma.productVariant.update({
                    where: { id: item.variantId },
                    data: { stock: { decrement: item.quantity } },
                });

                await prisma.stockMovement.create({
                    data: {
                        productVariantId: item.variantId,
                        type: 'OUT',
                        quantity: item.quantity,
                        reason: `SALE - ORDER #${newOrder.id}`,
                        userId: buyerId,
                    },
                });
            }
            
            await prisma.cart.update({
                where: { userId: buyerId },
                data: { items: { deleteMany: {} } },
            });
            
            await prisma.notification.create({
                data: {
                    userId: storeId, 
                    title: `Pesanan Baru #${newOrder.id} - Menunggu Pembayaran`,
                    message: `Pembeli #${buyerId} telah melakukan checkout. Total: Rp ${totalAmount.toFixed(2)}. Status: ${ORDER_STATUS.PENDING}.`,
                    type: 'ORDER_PENDING',
                },
            });

            return newOrder;
        }, {
            
            timeout: 10000 
        });

        res.status(201).json({
            message: 'Order berhasil dibuat dan menunggu pembayaran. Notifikasi dikirim ke Seller.',
            orderId: orderResult.id,
            totalAmount: orderResult.totalAmount.toFixed(2),
            paymentStatus: ORDER_STATUS.PENDING,
        });

    } catch (error) {
        console.error('Error saat Checkout (Transaksi Gagal):', error);
        
        if (error.message.includes('Stok kurang')) {
             return res.status(400).json({ message: error.message });
        }
        res.status(500).json({ message: 'Transaksi checkout gagal.', error: error.message });
    }
});

router.put('/orders/:orderId/status', authenticateToken, checkRole([ROLES.SELLER, ROLES.ADMIN]), async (req, res) => {
    const orderId = parseInt(req.params.orderId);
    const { newStatus } = req.body;
    const currentUserId = req.user.userId;

    if (!Object.values(ORDER_STATUS).includes(newStatus)) {
        return res.status(400).json({ message: 'Status order tidak valid.' });
    }

    try {
        const order = await prisma.order.findUnique({ where: { id: orderId } });
        
        if (!order) {
            return res.status(404).json({ message: 'Order tidak ditemukan.' });
        }

        if (req.user.role === ROLES.SELLER && order.storeId !== currentUserId) {
            return res.status(403).json({ message: 'Akses terlarang. Anda bukan pemilik toko dari order ini.' });
        }
        
        const updatedOrder = await prisma.order.update({
            where: { id: orderId },
            data: { status: newStatus },
        });
        
        await prisma.notification.create({
            data: {
                userId: updatedOrder.buyerId, 
                title: `Status Pesanan Anda #${updatedOrder.id} Diperbarui`,
                message: `Status order Anda telah diperbarui menjadi ${newStatus}.`,
                type: 'ORDER_STATUS_UPDATE',
            },
        });

        res.status(200).json({
            message: `Status Order #${orderId} berhasil diperbarui menjadi ${newStatus}. Notifikasi dikirim ke Buyer.`,
            data: updatedOrder,
        });
    } catch (error) {
        console.error('Error saat memperbarui status order:', error);
        res.status(500).json({ message: 'Gagal memperbarui status order.', error: error.message });
    }
});

router.get('/notifications', authenticateToken, async (req, res) => {
    const userId = req.user.userId;

    try {
        const notifications = await prisma.notification.findMany({
            where: { userId },
            orderBy: { createdAt: 'desc' },
            take: 20, 
        });

        res.status(200).json({ message: 'Daftar notifikasi berhasil diambil.', data: notifications });
    } catch (error) {
        console.error('Error saat mengambil notifikasi:', error);
        res.status(500).json({ message: 'Gagal mengambil notifikasi.', error: error.message });
    }
});

router.put('/notifications/:id/read', authenticateToken, async (req, res) => {
    const notificationId = parseInt(req.params.id);
    const userId = req.user.userId;

    try {
        const notification = await prisma.notification.update({
            where: { 
                id: notificationId,
                
                userId: userId, 
            },
            data: { isRead: true },
        });

        res.status(200).json({ message: 'Notifikasi berhasil ditandai sebagai sudah dibaca.', data: notification });
    } catch (error) {
        
        if (error.code === 'P2025') { 
            return res.status(404).json({ message: 'Notifikasi tidak ditemukan atau bukan milik pengguna ini.' });
        }
        console.error('Error menandai notifikasi:', error);
        res.status(500).json({ message: 'Gagal memperbarui status notifikasi.', error: error.message });
    }
});

app.use(API_PREFIX, router);
app.use((req, res) => {
    res.status(404).json({ message: 'Rute tidak ditemukan.' });
});

app.listen(port, () => {
    console.log(`Server Marketplace berjalan di http://localhost:${port}`);
    console.log(`JWT Secret: ${JWT_SECRET}`);
    console.log(`Tax Rate Default: ${DEFAULT_TAX_RATE}`);
});

process.on('beforeExit', async () => {
    await prisma.$disconnect();
});
