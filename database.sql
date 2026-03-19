-- database.sql
CREATE TABLE Users (
    UserID       INT PRIMARY KEY AUTO_INCREMENT,
    Username     VARCHAR(100) NOT NULL UNIQUE,
    Email        VARCHAR(254) NOT NULL UNIQUE,
    PasswordHash VARCHAR(255) NOT NULL,
    CreatedAt    DATETIME     NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_username CHECK (Username REGEXP '^[a-zA-Z0-9_]+$')
);
