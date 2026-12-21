CREATE TABLE public.invoices (
  id uuid primary key,
  user_id uuid not null,
  amount_cents int not null
);
CREATE POLICY "public_read" ON public.invoices FOR SELECT USING (true);
