import { ApiResponse } from "../utils/index.js";

const allowedDomains = ["gmail.com", "yopmail.com"];

export const emailValidator = (options = {}) => {
  const { skipAdminCheck = false } = options;

  return (req, res, next) => {
    const email = req.body?.email;

    if (!email || typeof email !== "string") {
      return res.status(404).json(ApiResponse.error("Email is required"));
    }

    const normalizedEmail = email.trim().toLowerCase();

    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!emailRegex.test(normalizedEmail)) {
      return res.status(400).json(ApiResponse.error("Invalid email format"));
    }

    const domain = normalizedEmail.split("@")[1];
    if (!allowedDomains.includes(domain)) {
      return res
        .status(400)
        .json(
          ApiResponse.error(
            `Email domain not allowed. Allowed domains: ${allowedDomains.join(
              ", "
            )}`
          )
        );
    }

    if (!skipAdminCheck) {
      const adminEmail = process.env.ADMIN_EMAIL;

      if (adminEmail) {
        const normalizedAdminEmail = adminEmail.trim().toLowerCase();

        if (normalizedEmail === normalizedAdminEmail) {
          return res
            .status(403)
            .json(
              ApiResponse.error(
                "Admin email cannot be used for registration or password reset"
              )
            );
        }
      }
    }

    req.body.email = normalizedEmail;

    next();
  };
};

export const emailValidation = emailValidator();
