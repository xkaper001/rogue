-- What a website is built with, as a list of names and versions.
ALTER TABLE web_pages ADD COLUMN technologies TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(technologies));
