import Stripe from 'stripe';

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!);

export async function POST() {
  const session = await stripe.checkout.sessions.create({
    mode: 'subscription',
    line_items: [{ price: process.env.PRICE_ID!, quantity: 1 }],
    success_url: 'https://app.example.com/success',
  });
  return Response.json({ url: session.url });
}
