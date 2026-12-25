-- CentralWatch targets are run by an agent on the customer's side (D17).
ALTER TABLE targets DROP CONSTRAINT IF EXISTS targets_type_check;
ALTER TABLE targets ADD CONSTRAINT targets_type_check CHECK (type IN ('rest','graphql','centralwatch'));
