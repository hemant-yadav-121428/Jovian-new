# # Stage 1: Build the Angular application
# FROM node:22 AS build

# # Set working directory
# WORKDIR /app

# # Copy package files and install dependencies
# COPY package.json package-lock.json ./
# RUN npm install

# # Copy the rest of the application code
# COPY . .

# # Build the Angular application for production
# RUN npm run build -- --configuration production

# # Stage 2: Serve the application using Nginx
# FROM nginx:alpine

# # Copy the built files from the previous stage
# COPY --from=build /app/dist/jovian-project-frontend/browser /usr/share/nginx/html

# # Copy custom Nginx configuration (optional)
# # Uncomment the following line if you have a custom nginx.conf file
# # COPY nginx.conf /etc/nginx/nginx.conf
# COPY nginx.conf /etc/nginx/conf.d/default.conf

# # Expose the port Nginx will serve on
# EXPOSE 80

# # Start Nginx
# CMD ["nginx", "-g", "daemon off;"]


# Stage 1: Dev environment (for live reload)
FROM node:22 AS development
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm install
COPY . .
CMD ["npm", "start"]

# Stage 2: Build the Angular application
# FROM node:22 AS build
# WORKDIR /app
# COPY package.json package-lock.json ./
# RUN npm install
# COPY . .
# RUN npm run build -- --configuration production

# # Stage 3: Serve with Nginx (Production)
# FROM nginx:alpine AS production
# COPY --from=build /app/dist/jovian-project-frontend/browser /usr/share/nginx/html
# COPY nginx.conf /etc/nginx/conf.d/default.conf
# EXPOSE 80
# CMD ["nginx", "-g", "daemon off;"]
